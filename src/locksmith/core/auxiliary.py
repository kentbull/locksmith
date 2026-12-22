"""Vault-owned live auxiliary exchanges; protocol owners retain their authority.

Signed pending Grants, DH keys and queued opening replies belong only to this
process. They never enter the accepted-message outbox or confer admission consent.
"""
from collections import deque
from copy import deepcopy
from dataclasses import dataclass
from datetime import timedelta
import time

from hio.base import doing
from keri import kering
from keri.acdc.dhking import Dhke
from keri.acdc.unblinding import Unblind
from keri.acdc import chaining, regeventing
from keri.app import agenting, forwarding
from keri.app.habbing import GroupHab
from keri.core import BlindState, BoundState, Parser, SealSource, SerderACDC, SerderKERI, messagize
from keri.help import helping
from keri.peer import exchanging

from locksmith.core import ipexing


class _FreshQuery:
    """Sign a requester's query at the moment its delivery slot starts.

    A queue position can stall behind another delivery for longer than a
    recipient's KRAM timeliness window, so the timestamp must not be fixed when
    the item is queued. The core owner's ``requery`` keeps the approved keys
    and requested scope and only renews the query's own ``dt`` and SAID; it
    never touches the Grant's accepted exchange lifetime.
    """
    def __init__(self, owner, operation):
        self.owner, self.operation = owner, operation

    def __call__(self):
        operation = self.operation
        deadline = self.owner.vault.exc.exchangeDeadline(operation.grant)
        if deadline is None or helping.nowUTC() >= deadline:
            raise kering.ValidationError('The original Grant deadline has elapsed')
        return operation.protocol.requery(operation.xid)


@dataclass
class _Operation:
    """One local approval bound to the original signed Grant."""
    hab: object
    grant: object
    xid: str
    protocol: object
    wire: bytes = b''
    phase: str = 'waiting'
    error: str = ''
    kind: str = 'dh'
    request_received: bool = False
    release_approved: bool = True
    submitted: bool = False
    group: object = None
    query: tuple | None = None
    query_retry_at: float = 0.0
    publication: bytes = b''


@dataclass
class _Query:
    """A fully authenticated first arrival waiting for local consent."""
    serder: object
    attachments: dict
    expires: object


class Auxiliary:
    """Compose approved live operations over one vault's normal protocol intake.

    This is the operation table and reply/query route handler. It holds no
    scheduler state: ending an operation is a phase transition, and the
    ``outgoing`` queue is drained by ``AuxiliaryDoer``, the same split as
    KERIpy's ``Exchanger`` and the ``MailboxDirector`` that drives it.
    """

    Terminal = ('cancelled', 'interrupted', 'expired', 'refused', 'verified', 'admitted')

    def __init__(self, vault):
        self.vault = vault
        self.operations = {}
        self._dh = {}
        self._unblind = {}
        self._queries = {}
        self._query_deadlines = {}
        self.outgoing = deque()
        self.inflight = None  # The outgoing item AuxiliaryDoer is sending now, if any.
        self._observed = {}
        from locksmith.core.group_dh import GroupIssuers
        from locksmith.core.group_holding import GroupHolders
        self.groups = GroupIssuers(self)
        self.holders = GroupHolders(self)
        from locksmith.core.group_unblind import GroupOpenings
        self.openings = GroupOpenings(self)
        from locksmith.core.group_presenting import GroupPresenters
        self.presenters = GroupPresenters(self)
        from locksmith.core.root_replicating import RootReplicas
        self.roots = RootReplicas(self)
        vault.hby.rtr.addRoute(Dhke.Route, self)
        vault.hby.rtr.addRoute(Unblind.Route, self, blinders=True, attachments=True)

    def _context(self, hab, said):
        """Authenticate a live pending issuance without accepting its credential."""
        message = self.vault.exc.pending(said)
        if message is None or hab.pre not in (message.pre, message.sad.get('ri')):
            return None
        xid = message.said if message.ilk == 'xip' else message.sad.get('x')
        context = self.vault.exc.pendingGrant(said, xid=xid, sender=message.pre,
                                              recipient=message.sad.get('ri'))
        nests = exchanging.loadParsedNestedSubstreams(self.vault.hby, said) if context else []
        return (message, xid) if context and len(context[1]) == 1 and len(nests) == 1 else None

    def _presentation(self, hab, said):
        """Read the exact live presentation, including pending missing openings."""
        message = (self.vault.hby.db.exns.get((said,))
                   or self.vault.exc.pending(said))
        if message is None or hab.pre not in (message.pre, message.sad.get('ri')):
            return None
        xid = message.said if message.ilk == 'xip' else message.sad.get('x')
        context = self.vault.exc.presentationContext(said, xid=xid,
            sender=message.pre, recipient=message.sad.get('ri'))
        return (message, xid) if context else None

    def _needs_openings(self, message):
        """Offer requests only while the core current graph still needs evidence."""
        if not self.vault.exc.complete(message.said):
            return True
        try:
            _, _, verdict, _ = self.vault.exc.reverifyGrant(message.said)
        except (kering.MissingChainError, kering.MissingSchemaError):
            return False
        return verdict.verdict == chaining.Verdicts.unknown and verdict.retryable

    def _owner(self, hab, kind='dh'):
        """Keep core operation owners and their transient state within this vault."""
        if hab is not self.vault.hby.habByPre(hab.pre):
            raise ValueError('Live agreement requires a local identifier')
        if kind == 'unblind':
            if hab.pre not in self._unblind:
                self._unblind[hab.pre] = Unblind(hab, self.vault.exc, self.vault.rgy,
                                               states=('issued', 'revoked', ''))
            return self._unblind[hab.pre]
        if hab.pre not in self._dh:
            self._dh[hab.pre] = Dhke(hab, self.vault.exc)
        return self._dh[hab.pre]

    def _snapshot(self, hab, message, xid, operation=None, *, kind='dh', group=True):
        """Expose identifiers and readiness, never private keys or registry roots."""
        if group and operation is not None and operation.group is not None:
            if operation.kind == 'unblind':
                return self.openings.snapshot(operation.group, operation)
            adapter = self.holders if hab.pre == message.sad['ri'] else self.groups
            return adapter.snapshot(operation.group, operation)
        if operation is None and kind == 'dh' and isinstance(hab, GroupHab) and hab.pre == message.sad['ri']:
            return self.holders.snapshot(self.holders.candidate(hab, message))
        phase = operation.phase if operation else ('approval_required'
                 if hab.pre == message.sad['ri'] else 'interrupted')
        kind = operation.kind if operation else kind
        route = Unblind.Route if kind == 'unblind' else Dhke.Route
        requester = message.sad['ri'] if kind == 'unblind' else message.pre
        if (operation and kind == 'unblind' and hab.pre == message.pre
                and not operation.release_approved and phase not in self.Terminal
                and (route, requester, xid) in self._queries):
            phase = 'approval_required'
        if kind == 'unblind' and operation is None:
            phase = 'request_required' if hab.pre == requester else 'approval_required'
        cutoff = self._query_deadlines.get((route, requester, xid))
        if operation is None and cutoff is not None and helping.nowUTC() >= cutoff:
            phase = 'expired'
        actions = ()
        if phase == 'approval_required':
            actions = ('approve_openings',) if kind == 'unblind' else ('approve_dh',)
        elif phase == 'request_required':
            actions = ('request_openings',)
        deadline = self.vault.exc.exchangeDeadline(message)
        return dict(aid=hab.pre, grant=message.said, xid=xid, kind=kind, phase=phase,
                    deadline=helping.toIso8601(deadline) if deadline else '',
                    active=operation is not None, submitted=operation.submitted if operation else False,
                    error=operation.error if operation else '', actions=actions,
                    credential=message.sad['a']['o'][0], sender=message.pre,
                    recipient=message.sad['ri'])

    def deliver_presentation(self, hab, grant, raw):
        """Send one threshold-authenticated pending group presentation as the elected lead.

        Pending Grants never enter the accepted-message outbox. Delivery grants
        no state-opening release; that remains a separate member approval.
        """
        key = (hab.pre, grant.said)
        if key in self.operations:
            return self.status(*key)
        owner = self._owner(hab, 'unblind')
        self.operations[key] = _Operation(hab, grant, grant.said, owner, raw,
            phase='sending', kind='unblind', release_approved=False)
        self.outgoing.append((key, grant.sad['ri'], raw, 'credential'))
        self.vault.signals.emit_doer_event('Auxiliary', 'changed', dict(aid=hab.pre, grant=grant.said))
        return self.status(*key)

    def pending(self, hab=None):
        """Return authenticated pending requests, separately from accepted inventory."""
        result = {}
        self.groups.scan()
        self.presenters.scan()
        for message in self.vault.exc.pendingIter():
            for pre in (message.pre, message.sad.get('ri')):
                local = self.vault.hby.habByPre(pre)
                if local is None or hab is not None and local is not hab:
                    continue
                if context := self._context(local, message.said):
                    result[(pre, message.said)] = self._snapshot(local, *context)
                elif context := self._presentation(local, message.said):
                    if self._needs_openings(message):
                        result[(pre, message.said)] = self._snapshot(local, *context, kind='unblind')
        # An authenticated request may address a presentation already accepted
        # by its sender. Acceptance itself never authorizes an opening reply.
        for _, message in self.vault.hby.db.exns.getTopItemIter():
            for pre in (message.pre, message.sad.get('ri')):
                local = self.vault.hby.habByPre(pre)
                if local is None or hab is not None and local is not hab:
                    continue
                if context := self._presentation(local, message.said):
                    requested = (Unblind.Route, message.sad['ri'], context[1]) in self._queries
                    eligible = requested if pre == message.pre else self._needs_openings(message)
                    if eligible:
                        result[(pre, message.said)] = self._snapshot(local, *context, kind='unblind')
        for key, operation in self.operations.items():
            if hab is None or operation.hab is hab:
                result[key] = self._snapshot(operation.hab, operation.grant,
                                              operation.xid, operation)
        for key, proposal in self.groups.proposals.items():
            if hab is None or proposal.hab is hab:
                result[key] = self.groups.snapshot(proposal, self.operations.get(key))
        # A live state-opening request on the same Grant stays the actionable row.
        for key, entry in self.presenters.entries.items():
            if (hab is None or entry.hab is hab) and key not in result:
                result[key] = self.presenters.snapshot(entry)
        return list(result.values())

    def observe_pending(self):
        """Notify views after authenticated intake or a live context changes."""
        current = {(row['aid'], row['grant']): row['phase'] for row in self.pending()}
        for key in self._observed.keys() | current.keys():
            if self._observed.get(key) != current.get(key):
                self.vault.signals.emit_doer_event('Auxiliary', 'changed', dict(aid=key[0], grant=key[1]))
        self._observed = current

    def status(self, aid, grant_said):
        """Read either a live operation or an authenticated pre-approval request."""
        self.groups.scan()
        if proposal := self.groups.proposals.get((aid, grant_said)):
            return self.groups.snapshot(proposal, self.operations.get((aid, grant_said)))
        if operation := self.operations.get((aid, grant_said)):
            return self._snapshot(operation.hab, operation.grant, operation.xid, operation)
        self.presenters.scan()
        if entry := self.presenters.entries.get((aid, grant_said)):
            return self.presenters.snapshot(entry)
        hab = self.vault.hby.habByPre(aid)
        if hab is not None and (context := self._context(hab, grant_said)):
            return self._snapshot(hab, *context)
        if hab is not None and (context := self._presentation(hab, grant_said)):
            message, xid = context
            # Match pending(): the presenter has nothing to approve before an
            # authenticated request for its openings exists.
            asked = (Unblind.Route, message.sad['ri'], xid)
            if hab.pre == message.pre and asked not in self._queries and asked not in self._query_deadlines:
                return None
            return self._snapshot(hab, *context, kind='unblind')
        return None

    def _changed(self, operation, phase, error=''):
        if (operation.phase, operation.error) != (phase, error):
            operation.phase, operation.error = phase, error
            if not self.vault.closed:  # Teardown records state; it does not fan out to views.
                self.vault.signals.emit_doer_event('Auxiliary', 'changed',
                    dict(aid=operation.hab.pre, grant=operation.grant.said))

    def begin_dh(self, hab, grant, attachment):
        """Explicitly approve and send one issuer's fresh, signed proofless Grant."""
        ipexing._require_vault(self.vault, hab)
        if grant.pre != hab.pre or grant.route != '/ipex/grant':
            raise ValueError('Select this issuer\'s exact Grant')
        wire = bytes(grant.raw + attachment)
        key = (hab.pre, grant.said)
        if key in self.operations:
            operation = self.operations[key]
            if operation.wire != wire or operation.phase in self.Terminal:
                raise ValueError('This live issuance cannot be replaced or resumed')
            return self.status(*key)
        if isinstance(hab, GroupHab):
            return self.groups.begin(hab, grant, attachment)
        self.vault.mbx.parser.parse(ims=bytearray(wire), local=True,
                                   version=kering.Vrsn_2_0)
        context = self._context(hab, grant.said)
        if context is None:
            raise kering.ValidationError('Grant is not an authenticated fresh issuance')
        owner = self._owner(hab)
        xid = owner.approve(grant.said)
        operation = _Operation(hab, grant, xid, owner, wire)
        self.operations[key] = operation
        self.outgoing.append((key, grant.sad['ri'], wire, 'credential'))
        owner.start(grant.said)  # Validate and keep the approved keys; the sent query is signed later.
        operation.query = (key, grant.sad['ri'], _FreshQuery(self, operation), 'reply')
        operation.query_retry_at = time.monotonic() + 1.0
        self.outgoing.append(operation.query)
        self.vault.signals.emit_doer_event('Auxiliary', 'changed', dict(aid=hab.pre, grant=grant.said))
        return self.status(*key)

    def _group_operation(self, proposal):
        """Own an explicitly approved group contribution before its threshold arrives."""
        key = (proposal.hab.pre, proposal.grant.said)
        if key not in self.operations:
            self.operations[key] = _Operation(proposal.hab, proposal.grant, proposal.grant.said,
                self._owner(proposal.hab), group=proposal)
            if proposal.grant.ilk != 'xip':
                self.operations[key].xid = proposal.grant.sad['x']
        return self.operations[key]

    def approve_dh(self, hab, grant_said, *, proposal=None):
        """Approve the issuee's exact authenticated pending Grant; never Admit it."""
        ipexing._require_vault(self.vault, hab)
        if isinstance(hab, GroupHab):
            grant = self.vault.exc.pending(grant_said)
            if grant is not None and grant.sad['ri'] == hab.pre:
                return self.holders.approve(hab, grant_said, proposal)
            return self.groups.approve(hab, grant_said, proposal)
        existing = self.operations.get((hab.pre, grant_said))
        if existing is not None and existing.phase in self.Terminal:
            raise kering.ValidationError('This live agreement has ended; start a new exchange')
        current = self.status(hab.pre, grant_said)
        if current is not None and current['phase'] in self.Terminal:
            raise kering.ValidationError('The original auxiliary request deadline has elapsed')
        context = self._context(hab, grant_said)
        if context is None or context[0].sad['ri'] != hab.pre:
            raise kering.ValidationError('Select a live issuance addressed to this identifier')
        owner = self._owner(hab)
        xid = owner.approve(grant_said)
        key = (hab.pre, grant_said)
        if key not in self.operations:
            self.operations[key] = _Operation(hab, context[0], xid, owner)
        self._retry_queries(self.operations[key])
        return self.status(*key)

    def agreement_ready(self, aid, grant_said):
        """Let issuance read readiness while roots remain exclusively in Keeper."""
        operation = self.operations[(aid, grant_said)]
        if operation.group is not None and not operation.group.started:
            return False
        return operation.protocol.complete(operation.xid)

    def request_openings(self, hab, grant_said, *, proposer=None):
        """Explicitly request missing current proofs for this new live Grant."""
        ipexing._require_vault(self.vault, hab)
        existing = self.operations.get((hab.pre, grant_said))
        if existing is not None:
            if existing.kind != 'unblind' or existing.phase in self.Terminal:
                raise kering.ValidationError('This live operation has ended; use a new presentation')
            return self.status(hab.pre, grant_said)
        context = self._presentation(hab, grant_said)
        if context is None or context[0].sad['ri'] != hab.pre:
            raise kering.ValidationError('Select a new live presentation addressed to this identifier')
        if isinstance(hab, GroupHab):
            return self.openings.approve(hab, context[0], proposer=proposer, requester=True)
        owner = self._owner(hab, 'unblind')
        xid = owner.approve(grant_said)
        operation = _Operation(hab, context[0], xid, owner, kind='unblind')
        key = (hab.pre, grant_said)
        self.operations[key] = operation
        try:
            owner.start(grant_said)  # Validate now; the sent query is signed when its delivery starts.
        except kering.KeriError as error:
            self._terminate(operation, 'refused', str(error))
            raise
        operation.query = (key, context[0].pre, _FreshQuery(self, operation), 'reply')
        operation.query_retry_at = time.monotonic() + 1.0
        self.outgoing.append(operation.query)
        self.vault.signals.emit_doer_event('Auxiliary', 'changed', dict(aid=hab.pre, grant=grant_said))
        return self.status(*key)

    def approve_openings(self, hab, grant_said, *, proposer=None):
        """Approve core minimal proof selection for one exact live presentation."""
        ipexing._require_vault(self.vault, hab)
        existing = self.operations.get((hab.pre, grant_said))
        if existing is not None and (existing.kind != 'unblind' or existing.phase in self.Terminal):
            raise kering.ValidationError('This live operation has ended; use a new presentation')
        current = self.status(hab.pre, grant_said)
        if current is not None and current['phase'] in self.Terminal:
            raise kering.ValidationError('The original opening request deadline has elapsed')
        context = self._presentation(hab, grant_said)
        if context is None or context[0].pre != hab.pre:
            raise kering.ValidationError('Select this identifier\'s new live presentation')
        if isinstance(hab, GroupHab):
            return self.openings.approve(hab, context[0], proposer=proposer, requester=False)
        owner = self._owner(hab, 'unblind')
        xid = owner.approve(grant_said)
        key = (hab.pre, grant_said)
        if existing is None:
            self.operations[key] = _Operation(hab, context[0], xid, owner, kind='unblind')
        else:
            existing.release_approved = True
            self._changed(existing, 'waiting')
        self._retry_queries(self.operations[key])
        return self.status(*key)

    def _query_attachments(self, serder, attachments):
        allowed = ('sigers', 'cigars', 'lsgs', 'tsgs')
        if serder.route == Unblind.Route:
            allowed += ('nests',)
        if any(value for name, value in attachments.items()
               if name not in (*allowed, 'local', 'source')):
            raise kering.ValidationError('Auxiliary query carries unsupported attachments')
        data = serder.sad.get('q')
        field = 're' if serder.route == Unblind.Route else 'pk'
        if (serder.route not in (Dhke.Route, Unblind.Route) or serder.sad.get('rr') != serder.route
                or not isinstance(data, dict) or set(data) != {'x', field}
                or not isinstance(data['x'], str) or not isinstance(data[field], dict)):
            raise kering.ValidationError('Invalid auxiliary query')
        selected = {name: attachments[name] for name in allowed if attachments.get(name)}
        signatures = {name: value for name, value in selected.items() if name != 'nests'}
        if not exchanging.verifyQueryAttachments(self.vault.hby, serder, **signatures):
            raise kering.MissingSignatureError('Auxiliary query needs its complete sender threshold')
        return selected

    def processQuery(self, serder, **attachments):
        """Retain a post-parser authenticated first arrival without granting consent."""
        selected = self._query_attachments(serder, attachments)
        operation = next((op for op in self.operations.values()
                          if op.hab.pre == serder.pre and op.xid == serder.sad['q']['x']), None)
        if (serder.route == Unblind.Route and operation is not None
                and operation.group is not None and operation.kind == 'unblind'
                and operation.group.requester and operation.phase not in self.Terminal):
            self.openings.check(operation.group)
            operation.protocol.processQuery(serder, **selected)
            self._drain(operation)
            return
        if (serder.route == Dhke.Route and operation is not None and operation.group is not None
                and operation.hab.pre == operation.grant.pre
                and operation.group.started and operation.group.query_signed):
            self.groups._live(operation.group)
            operation.protocol.processQuery(serder, **selected)
            self._drain(operation)
            return
        key = (serder.route, serder.pre, serder.sad['q']['x'])
        if any(op.xid == key[2] and op.phase in self.Terminal
               for op in self.operations.values()):
            raise kering.ValidationError('This live agreement has ended')
        previous = self._queries.get(key)
        if previous is not None:
            if previous.serder.raw != serder.raw:
                raise kering.ValidationError('Conflicting query for this live transaction')
            return
        wire = exchanging.serializeParsedSubstream(dict(serder=serder, **selected))
        if len(self._queries) >= 32 or len(wire) > 65536:
            raise kering.ValidationError('Too many waiting auxiliary requests')
        expires = self._query_deadlines.get(key)
        if expires is None:
            expires = helping.nowUTC() + timedelta(minutes=5)  # Explicit KRAM-off consent wait.
        kramer = self.vault.kramer
        if kramer.enabled and not any(kramer.denial(serder).startswith(value) for value in kramer.denials):
            expires = kramer.deadline(serder)
            if expires is None:
                raise kering.ValidationError('Auxiliary query has no accepted receipt time')
        expires = self._query_deadlines.setdefault(key, expires)
        if helping.nowUTC() >= expires:
            raise kering.ValidationError('The original auxiliary request deadline has elapsed')
        self._queries[key] = _Query(serder, deepcopy(selected), expires)
        for operation in self.operations.values():
            self._retry_queries(operation)
        self.observe_pending()

    def _retry_queries(self, operation):
        unblind = operation.kind == 'unblind'
        requester = operation.grant.sad['ri'] if unblind else operation.grant.pre
        responder = operation.grant.pre if unblind else operation.grant.sad['ri']
        key = (Unblind.Route if unblind else Dhke.Route, requester, operation.xid)
        query = self._queries.get(key)
        if (query is None or operation.hab.pre != responder
                or operation.phase in self.Terminal or not operation.release_approved):
            return
        deadline = self.vault.exc.exchangeDeadline(operation.grant)
        if deadline is None or helping.nowUTC() >= min(deadline, query.expires):
            self._queries.pop(key, None)
            self._terminate(operation, 'expired', 'The original request deadline has elapsed')
            return
        try:
            if unblind and operation.request_received:
                operation.protocol.respond(operation.xid)
            else:
                operation.protocol.processQuery(query.serder, **deepcopy(query.attachments))
                if operation.group is not None:
                    if unblind:
                        self.openings.peer_query(operation, query)
                    elif operation.hab.pre == operation.grant.sad['ri']:
                        self.holders.peer_query(operation, query)
        except kering.MissingOpeningError as error:
            operation.request_received = True
            self._changed(operation, 'waiting', str(error))
            return
        except kering.ValidationError as error:
            self._queries.pop(key, None)
            self._terminate(operation, 'refused', str(error))
            raise
        self._queries.pop(key, None)
        self._drain(operation)
        if unblind and operation.group is None:
            self._changed(operation, 'answered')

    def processReply(self, *, serder, diger, route, cigars=None, tsgs=None,
                     bsqs=None, bsss=None, attachments=None):
        """Dispatch only to an explicitly approved exact Grant and opposite party."""
        data = serder.sad.get('a') or {}
        unblind = route == Unblind.Route
        candidates = [op for op in self.operations.values()
                      if op.xid == data.get('x') and op.kind == ('unblind' if unblind else 'dh')
                      and ((op.hab.pre == (op.grant.sad['ri'] if unblind else op.grant.pre)
                            and serder.pre == (op.grant.pre if unblind else op.grant.sad['ri']))
                           or op.group is not None and op.group.started
                           and op.hab.pre == (op.grant.pre if unblind else op.grant.sad['ri']) == serder.pre)]
        if (route not in (Dhke.Route, Unblind.Route) or len(candidates) != 1
                or candidates[0].phase in self.Terminal):
            raise kering.ValidationError('Reply has no matching local approval')
        operation = candidates[0]
        kwa = dict(bsqs=bsqs, bsss=bsss, attachments=attachments) if unblind else {}
        try:
            operation.protocol.processReply(serder=serder, diger=diger, route=route,
                                           cigars=cigars, tsgs=tsgs, **kwa)
            if unblind:
                self._drain(operation)
                if operation.hab.pre == operation.grant.sad['ri']:
                    if (operation.group is not None and operation.protocol.complete(operation.xid)
                            and serder.said not in operation.group.forwarded):
                        operation.group.forwarded.add(serder.said)
                        stored = Parser(version=kering.Vrsn_2_0).parseOneBare(
                            ims=operation.hab.loadReply(diger), processive=False)
                        verified, _, _, _, _ = exchanging.verifyAttachments(self.vault.hby, serder,
                            tsgs=stored.tsgs)
                        proofs = {opening.said: opening for opening
                                  in operation.protocol.openings(operation.xid).values()}
                        raw = messagize(serder, cigars=cigars, tsgs=verified,
                            bonds=[proof.data for proof in proofs.values()], gvrsn=kering.Vrsn_2_0)
                        self.openings.broadcast(operation, raw, 'reply')
                    self._finish_openings(operation)
            else:
                self._drain(operation)
        except (kering.MissingChainError, kering.MissingAnchorError, kering.MissingSchemaError) as error:
            self._changed(operation, 'waiting', str(error))
        except kering.ValidationError as error:
            self._terminate(operation, 'refused', str(error))
            raise

    def _finish_openings(self, operation):
        """Finish only after the core owner reports an authenticated reply."""
        if not operation.protocol.complete(operation.xid):
            return
        if not operation.protocol.finish(operation.xid):
            return
        if self.vault.exc.complete(operation.grant.said):
            ipexing._validate_grant_graph(self.vault, operation.grant.said)
            self._changed(operation, 'verified')

    def _drain(self, operation):
        while operation.protocol.cues:
            cue = operation.protocol.cues.popleft()
            if cue['kin'] == 'replicate':
                # The group custodian retained new roots; every other current member is owed a copy.
                self.roots.replicate(operation.hab, cue['registries'], self._hints(operation))
                continue
            if operation.group is not None:
                if cue['kin'] == 'sign':
                    adapter = self.openings if operation.kind == 'unblind' else self.holders
                    adapter.signing(operation, cue['msg'])
                    continue
                if cue['kin'] == 'query' and operation.kind != 'unblind':
                    if operation.group.query_sent:
                        continue
                    operation.group.query_sent = True
            if operation.kind == 'unblind' and operation.group is not None:
                identity = (cue['kin'], bytes(cue['msg']))
                if identity in operation.group.sent:
                    continue
                operation.group.sent.add(identity)
            if operation.kind == 'unblind' and cue['kin'] == 'reply':
                # Adopt the same authenticated own reply before a returned Admit can reference this Grant.
                try:
                    if operation.group is None or not operation.group.finished:
                        operation.protocol.finish(operation.xid)
                        if operation.group is not None:
                            operation.group.finished = True
                    self._changed(operation, 'answered')
                except kering.KeriError as error:
                    self._terminate(operation, 'refused', str(error))
                    raise
            item = ((operation.hab.pre, operation.grant.said), cue['dest'], bytes(cue['msg']), 'reply')
            if cue['kin'] == 'query' and operation.kind == 'dh':
                operation.query = item
                operation.query_retry_at = time.monotonic() + 1.0
            self.outgoing.append(item)

    def _hints(self, operation):
        """Map each registry of this Grant to its ACDC SAID, the copy's commitment hint."""
        try:
            nests = exchanging.loadParsedNestedSubstreams(self.vault.hby, operation.grant.said)
        except (kering.KeriError, ValueError, KeyError):
            return {}
        return {nest.serder.sad['rd']: nest.serder.said for nest in nests if nest.serder.sad.get('rd')}

    def _publish(self, operation):
        """Deliver the accepted, anchored issued BUP so the issuee can finish its DH setup.

        The issuee completes only from the current issued registry head, which
        the issuer authors and anchors. Like the group lead's publication and
        the KERIpy reference issuer, deliver it once on the credential topic;
        the delivery adds the issuer's public KEL and TEL support.
        """
        if operation.publication:
            return
        nest = exchanging.loadParsedNestedSubstreams(self.vault.hby, operation.grant.said)[0]
        event = self.vault.rgy.store.headEvent(nest.serder.sad['rd'])
        sn, said = regeventing.vetAnchor(event, db=operation.hab.db, issuer=operation.hab.pre)
        operation.publication = bytes(messagize(event, bonds=[SealSource(s=f'{sn:x}', d=said)],
                                                gvrsn=kering.Vrsn_2_0))
        self.outgoing.append(((operation.hab.pre, operation.grant.said),
                              operation.grant.sad['ri'], operation.publication, 'credential'))

    def publishing(self, operation, wire, destination, topic):
        """Is this outgoing item a verified operation's own publication?

        A publication is the table's last action for a verified operation. It
        carries accepted public evidence, not live agreement state, so delivery
        neither stops it as terminal nor rechecks the finished DH exchange.
        """
        if operation.phase != 'verified':
            return False
        if operation.group is None:
            return bool(operation.publication) and wire == operation.publication
        hab = operation.hab
        return (wire == operation.group.publication
                or operation.kind == 'unblind' and topic == 'reply'
                and destination in hab.db.signingMembers(pre=hab.pre))

    def _retry_query(self, operation):
        """Queue another delivery of the requester's query, signed fresh when it is sent.

        Resending the earlier bytes cannot succeed once they age past the
        recipient's timeliness window, and a refused or unanswered query was
        never authenticated there. Retrying stops with the Grant's own deadline.
        """
        item = operation.query
        if item is None or operation.protocol.complete(operation.xid):
            return
        if time.monotonic() < operation.query_retry_at:
            return
        if item not in self.outgoing and item != self.inflight:
            self.outgoing.append(item)
            operation.query_retry_at = time.monotonic() + 1.0

    def process(self):
        """Retry approved operations from existing evidence, without another intake."""
        self.groups.scan()
        self.holders.reconcile()
        self.presenters.process()
        self.roots.process()
        for key, query in list(self._queries.items()):
            if helping.nowUTC() >= query.expires:
                self._queries.pop(key)
                for operation in self.operations.values():
                    if (operation.xid == key[2]
                            and operation.hab.pre != key[1]
                            and operation.phase not in self.Terminal):
                        self._terminate(operation, 'expired', 'The original request deadline has elapsed')
        for operation in self.operations.values():
            if operation.phase in self.Terminal:
                continue
            deadline = self.vault.exc.exchangeDeadline(operation.grant)
            # An issuer group proposal has no accepted lifetime until threshold intake.
            awaiting = (deadline is None and operation.group is not None and operation.kind == 'dh'
                        and operation.hab.pre == operation.grant.pre and self.groups.partial(operation.grant))
            if not awaiting and (deadline is None or helping.nowUTC() >= deadline):
                self._terminate(operation, 'expired', 'The original Grant deadline has elapsed')
                continue
            if operation.kind == 'unblind' and operation.hab.pre == operation.grant.pre:
                try:
                    if self._admitted(operation):
                        self._terminate(operation, 'admitted')
                        continue
                except kering.ValidationError as error:
                    self._terminate(operation, 'refused', str(error))
                    continue
            if operation.group is not None:
                try:
                    adapter = (self.openings if operation.kind == 'unblind' else
                               self.holders if operation.hab.pre == operation.grant.sad['ri'] else self.groups)
                    adapter.progress(operation)
                except (kering.MissingChainError, kering.MissingAnchorError, kering.MissingSchemaError,
                        kering.MissingOpeningError) as error:
                    self._changed(operation, 'waiting', str(error))
                    continue
                except kering.ValidationError as error:
                    self._terminate(operation, 'refused', str(error))
                    continue
                if not operation.group.started:
                    continue
            if operation.kind == 'unblind':
                try:
                    if operation.wire and self._admitted(operation):
                        self._terminate(operation, 'admitted')
                        continue
                    if operation.hab.pre == operation.grant.sad['ri']:
                        self._retry_query(operation)
                        self._finish_openings(operation)
                    else:
                        self._retry_queries(operation)
                except (kering.MissingChainError, kering.MissingAnchorError, kering.MissingSchemaError) as error:
                    self._changed(operation, 'waiting', str(error))
                except kering.ValidationError as error:
                    if operation.phase not in self.Terminal:
                        self._terminate(operation, 'refused', str(error))
                continue
            if self.vault.exc.complete(operation.grant.said):
                try:
                    ipexing._validate_grant_graph(self.vault, operation.grant.said)
                    if operation.group is not None:
                        adapter.publish(operation)
                    elif operation.hab.pre == operation.grant.pre:
                        self._publish(operation)
                    self._changed(operation, 'verified')
                except kering.KeriError as error:
                    self._terminate(operation, 'refused', str(error))
                continue
            try:
                self._retry_query(operation)
                self._retry_queries(operation)
                if operation.phase in self.Terminal or not operation.protocol.complete(operation.xid):
                    continue
                nest = exchanging.loadParsedNestedSubstreams(self.vault.hby, operation.grant.said)[0]
                head = self.vault.rgy.store.headEvent(nest.serder.sad['rd'])
                if head is None or head.ilk == 'rip':
                    self._changed(operation, 'waiting', 'Waiting for the accepted issuance update')
                    continue
                operation.protocol.finish(operation.xid)
                if self.vault.exc.complete(operation.grant.said):
                    ipexing._validate_grant_graph(self.vault, operation.grant.said)
                    if operation.group is not None:
                        adapter.publish(operation)
                    elif operation.hab.pre == operation.grant.pre:
                        self._publish(operation)
                    self._changed(operation, 'verified')
            except (kering.MissingChainError, kering.MissingAnchorError, kering.MissingSchemaError) as error:
                self._changed(operation, 'waiting', str(error))
            except kering.ValidationError as error:
                self._terminate(operation, 'refused', str(error))
            self._drain(operation)
        self.observe_pending()

    def _admitted(self, operation):
        response = self.vault.exc.response(operation.grant.said)
        if response is None:
            return False
        message = operation.grant
        if (response.route != '/ipex/admit' or response.pre != message.sad['ri']
                or response.sad['ri'] != message.pre or response.sad.get('p') != message.said
                or response.sad.get('x') != operation.xid or not self.vault.exc.complete(response.said)):
            raise kering.ValidationError('Selected presentation has an incompatible terminal response')
        exchanging.verify(self.vault.hby, response)
        return True

    def _terminate(self, operation, phase, error=''):
        """Drop ephemeral authority and queued work while retaining encrypted roots/history.

        Ending an operation is a state transition only. An in-flight delivery
        reads the terminal phase on its next tick, stops itself and releases its
        transport; ``AuxiliaryDoer`` then removes it from the scheduler.
        """
        if operation.release_approved and (operation.group is None or operation.group.started):
            operation.protocol.abandon(operation.xid)
        self._changed(operation, phase, error)
        key = (operation.hab.pre, operation.grant.said)
        self.outgoing = deque(item for item in self.outgoing if item[0] != key)
        self._queries = {item: value for item, value in self._queries.items() if item[2] != operation.xid}

    def abandon(self, aid, grant_said):
        operation = self.operations[(aid, grant_said)]
        if operation.phase in self.Terminal:
            raise kering.ValidationError('This live agreement has already ended')
        self._terminate(operation, 'cancelled')

    def close(self):
        """Abandon ephemeral state before the vault's stores close."""
        for operation in self.operations.values():
            if operation.phase not in self.Terminal:
                self._terminate(operation, 'interrupted')
        self._queries.clear()
        self._query_deadlines.clear()
        self.groups.proposals.clear()
        self.groups.seen.clear()
        self.holders.entries.clear()
        self.holders.noticed.clear()
        self.openings.entries.clear()
        self.openings.pending.clear()
        self.presenters.clear()
        self.outgoing.clear()


class AuxiliaryDoer(doing.DoDoer):
    """Schedule one vault's Auxiliary table: process it, then send its queue one item at a time.

    ``run`` is the only code that extends or removes a delivery child, always
    as a pair in its own frame. Vault close reaches the table once, from the
    ``finally``, after HIO's exit cascade has already closed the delivery.
    """
    def __init__(self, auxiliary, **kwa):
        self.auxiliary = auxiliary
        self.delivery = None
        super().__init__(doers=[doing.doify(self.run)], **kwa)

    def run(self, tymth=None, tock=0.0, **kwa):
        self.wind(tymth)
        auxiliary = self.auxiliary
        try:
            yield self.tock
            while not auxiliary.vault.closed:
                auxiliary.process()
                if self.delivery is not None and self.delivery.done:
                    self.remove([self.delivery])
                    self.delivery = auxiliary.inflight = None
                if self.delivery is None and auxiliary.outgoing:
                    item = auxiliary.outgoing.popleft()
                    self.delivery, auxiliary.inflight = _Delivery(auxiliary, *item), item
                    self.extend([self.delivery])
                yield .1
        finally:
            auxiliary.inflight = None
            auxiliary.close()


class _Delivery(doing.DoDoer):
    """Send one exact live auxiliary message with ordinary public support and cleanup."""
    def __init__(self, owner, key, destination, wire, topic):
        self.owner, self.key = owner, key
        self.destination, self.wire, self.topic = destination, wire, topic
        self.item = (key, destination, wire, topic)
        super().__init__(doers=[doing.doify(self.send)])

    def send(self, tymth=None, tock=0.0, **kwa):
        self.wind(tymth)
        yield self.tock
        delivery = None
        operation = self.owner.operations[self.key]
        vault, hab = self.owner.vault, operation.hab
        original = vault.exc.exchangeDeadline(operation.grant)

        def check():
            ipexing._require_vault(vault, hab)
            deadline = vault.exc.exchangeDeadline(operation.grant)
            publication = self.owner.publishing(operation, self.wire, self.destination, self.topic)
            if (operation.phase in self.owner.Terminal and not publication or original is None or deadline is None
                    or deadline != original or helping.nowUTC() >= deadline):
                raise kering.ValidationError('The original live presentation deadline or approval has ended')
            if operation.kind == 'dh' and not publication:
                # A verified publication follows the accepted Grant; the core owner then
                # reports the live operation as finished, which is not a refusal to publish.
                operation.protocol.complete(operation.xid)  # Recheck the DH protocol owner before egress.
            if operation.kind == 'unblind':
                if operation.release_approved:
                    operation.protocol.complete(operation.xid)  # Core live scope/head checks also run when False.
                else:
                    context = self.owner._presentation(hab, operation.grant.said)
                    if context is None or context[0].raw != operation.grant.raw:
                        raise kering.ValidationError('The exact approved presentation is no longer live')
        try:
            if (operation.query is not None
                    and operation.query == self.item
                    and operation.protocol.complete(operation.xid)):
                return
            check()
            if callable(self.wire):
                self.wire = self.wire()  # Timestamp a query only as its delivery begins.
            ipexing._require_route(hab, self.destination)
            parsed = Parser(version=kering.Vrsn_2_0).parseOne(
                ims=bytearray(self.wire), processive=False)
            message, wire = parsed.serder, self.wire
            if message.ilk in ('qry', 'rpy'):
                # The core owner returns a nested CESR substream. StreamPoster
                # takes a top-level body and its exact parsed attachment values.
                wire = messagize(message, sigers=parsed.sigers, tsgs=parsed.tsgs,
                    lsgs=parsed.lsgs, cigars=parsed.cigars,
                    bonds=[BlindState(*value) for value in parsed.bsqs]
                          + [BoundState(*value) for value in parsed.bsss],
                    nests=[exchanging.serializeParsedSubstream(nest) for nest in parsed.nests],
                    gvrsn=kering.Vrsn_2_0)
            if not wire.startswith(message.raw):
                raise kering.ValidationError('Expected a complete signed auxiliary message')
            sender = hab.mhab if isinstance(hab, GroupHab) else hab
            poster = forwarding.StreamPoster(hby=vault.hby, hab=sender,
                recp=self.destination, topic=self.topic, version=kering.Vrsn_2_0)
            nests = exchanging.loadParsedNestedSubstreams(vault.hby, operation.grant.said)
            prefixes = dict.fromkeys([hab.pre, *(nest.serder.israid for nest in nests)])
            for pre in prefixes:
                kever = vault.hby.kevers[pre]
                for raw in vault.hby.db.cloneDelegation(kever, gvrsn=kering.Vrsn_2_0):
                    event = SerderKERI(raw=raw)
                    poster.send(serder=event, attachment=raw[event.size:])
                for raw in vault.hby.db.clonePreIter(pre, gvrsn=kering.Vrsn_2_0):
                    event = SerderKERI(raw=raw)
                    poster.send(serder=event, attachment=raw[event.size:])
            # Fresh issuance support is public; the secret root never enters transport.
            registries = {nest.serder.sad.get('rd') for nest in nests}
            for regid in registries - {None}:
                issuer = vault.rgy.store.seqEvent(regid, 0).israid
                for raw in vault.rgy.store.cloneTelIter(regid):
                    event = SerderACDC(raw=raw)
                    sn, said = regeventing.vetAnchor(event, db=vault.hby.db, issuer=issuer)
                    public = messagize(event, bonds=[SealSource(s=f'{sn:x}', d=said)], gvrsn=kering.Vrsn_2_0)
                    poster.send(serder=event, attachment=public[event.size:], gvrsn=kering.Vrsn_2_0)
            poster.send(serder=message, attachment=wire[message.size:])
            doers = poster.deliver()
            if not doers:
                raise kering.ConfigurationError('No transport could submit this auxiliary message')
            delivery = doing.DoDoer(doers=doers, tymth=self.tymth)
            delivery.enter()
            deadline = self.tyme + 30
            while not delivery.recur(tyme=self.tyme):
                check()
                if self.tyme >= deadline:
                    raise TimeoutError('Auxiliary delivery timed out')
                yield self.tock
            check()
            for messenger in poster.messagers:
                if isinstance(messenger, agenting.HTTPStreamMessenger) and messenger.failed:
                    # Without a response, the transport error is the useful reason.
                    reason = messenger.error if messenger.rep is None else 'Auxiliary transport request failed'
                    raise kering.ValidationError(str(reason)) from messenger.error
            if isinstance(message, SerderKERI) and message.route == '/ipex/grant':
                operation.submitted = True
                if operation.phase == 'sending':
                    self.owner._changed(operation, 'waiting_request')
        except (OSError, ValueError, kering.KeriError) as error:
            if operation.phase not in self.owner.Terminal:
                self.owner._changed(operation, 'waiting', str(error))
        finally:
            if delivery is not None:
                delivery.exit()


def install(vault):
    """Wire live operations into the existing vault's single parser/reply owners.

    The same function supports construction and scheduler-safe test composition;
    its caller adds the returned child through the HIO scheduler API.
    """
    vault.rvy = vault.hby.rvy
    vault.rvy.cues = vault.cues
    vault.kvy.rvy = vault.rvy
    vault.auxiliary = Auxiliary(vault)
    vault.kvy.qvy = vault.auxiliary
    vault.auxiliary_doer = AuxiliaryDoer(vault.auxiliary)
    return vault.auxiliary_doer
