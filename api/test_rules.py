"""Isolated reference model for invariant tests only. Never mount as HTTP handlers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest


def grants(sources, denies):
    return set().union(*sources.values()) - denies


def progress(target, batches):
    actual = sum(sent for _,sent,_ in batches)
    pending = sum(max(size-sent,0) for size,sent,active in batches if active)
    return actual,pending,max(target-actual-pending,0),max(actual+pending-target,0)


def complete(actor, owners, sent, target, reason, verified):
    if actor not in owners or not verified:
        return 403
    return 422 if sent < target and not reason.strip() else 200


class Rules(unittest.TestCase):
    def test_shared_access_survives_detach(self):
        sources = {'user':{1,2,3},'group':{3,4,5}}
        sources['user'].remove(3)
        self.assertEqual(grants(sources,set()),{1,2,3,4,5})
        self.assertNotIn(3,grants(sources,{3}))
        del sources['group']
        self.assertEqual(grants(sources,set()),{1,2})

    def test_progress_and_overrun(self):
        self.assertEqual(progress(50,[(10,5,True)]*3),(15,15,20,0))
        self.assertEqual(progress(50,[(60,55,True)]),(55,5,0,10))
        self.assertEqual(progress(50,[(10,6,False)]),(6,0,44,0))

    def test_manual_completion(self):
        def finish(actor='sender', sent=8, reason='', verified=True):
            return complete(actor,{'sender','owner'},sent,10,reason,verified)
        self.assertEqual(finish(),422)
        self.assertEqual(finish(reason='customer accepted'),200)
        self.assertEqual(finish('owner',10),200)
        self.assertEqual(finish('observer',10),403)
        self.assertEqual(finish('sender',10,verified=False),403)


class DecisionRace(unittest.TestCase):
    """One tenant-scoped delivery and synthetic session principals."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name)/'test.sqlite')
        with closing(sqlite3.connect(self.db)) as con:
            con.executescript("""
                CREATE TABLE batch(tenant TEXT, id TEXT, state TEXT, version INTEGER,
                                   snapshot TEXT, applicant TEXT, PRIMARY KEY(tenant,id));
                INSERT INTO batch VALUES('A','b','pending',3,'frozen','dev');
                CREATE TABLE dedup(tenant TEXT, actor TEXT, key TEXT, payload TEXT,
                                   PRIMARY KEY(tenant,actor,key));
                CREATE TABLE audit(actor TEXT, action TEXT);
                CREATE TABLE outbox(job TEXT PRIMARY KEY);
            """)

    def decide(self, actor='ceo', action='approve', version=3, snapshot='frozen', key='test',
               tenant='A', fail=False):
        if actor not in ('ceo','dev','cto'):
            return 401
        with closing(sqlite3.connect(self.db)) as con, con:
            con.execute('BEGIN IMMEDIATE')
            row = con.execute('SELECT state,version,snapshot,applicant FROM batch WHERE tenant=? AND id=?',
                              (tenant,'b')).fetchone()
            if not row:
                return 404
            if action not in ('approve','withdraw'):
                return 422
            if actor != ('ceo' if action=='approve' else row[3]):
                return 403
            payload = repr((action,version,snapshot))
            old = con.execute('SELECT payload FROM dedup WHERE tenant=? AND actor=? AND key=?',
                              (tenant,actor,key)).fetchone()
            if old:
                return 200 if old[0]==payload else 409
            if row[:3] != ('pending',version,snapshot):
                return 409
            con.execute('UPDATE batch SET state=?,version=version+1 WHERE tenant=? AND id=?',
                        ('transferring' if action=='approve' else 'withdrawn',tenant,'b'))
            con.execute('INSERT INTO dedup VALUES(?,?,?,?)',(tenant,actor,key,payload))
            con.execute('INSERT INTO audit VALUES(?,?)',(actor,action))
            if fail:
                raise RuntimeError('synthetic failure before job creation')
            if action=='approve':
                con.execute("INSERT INTO outbox VALUES('A:b:3:issue')")
            return 200

    def counts(self):
        with closing(sqlite3.connect(self.db)) as con:
            return con.execute('SELECT state,(SELECT COUNT(*) FROM audit),(SELECT COUNT(*) FROM outbox) FROM batch').fetchone()

    def test_denied_requests_do_not_mutate(self):
        for args, code in [({'actor':'anonymous'},401),({'actor':'cto'},403),({'actor':'dev'},403),
                           ({'tenant':'B'},404),({'version':2},409),({'snapshot':'edited'},409)]:
            self.assertEqual(self.decide(**args),code)
        self.assertEqual(self.counts(),('pending',0,0))

    def test_retry_and_conflict(self):
        self.assertEqual(self.decide(),200)
        self.assertEqual(self.decide(),200)
        self.assertEqual(self.decide(snapshot='different'),409)
        self.assertEqual(self.decide(key='new'),409)
        self.assertEqual(self.counts(),('transferring',1,1))

    def test_rollback(self):
        with self.assertRaises(RuntimeError):
            self.decide(fail=True)
        self.assertEqual(self.counts(),('pending',0,0))
        self.assertEqual(self.decide(),200)
        self.assertEqual(self.counts(),('transferring',1,1))

    def test_approve_vs_withdraw(self):
        gate = threading.Barrier(2, timeout=5)
        def run(action):
            gate.wait()
            return self.decide('ceo' if action=='approve' else 'dev', action)
        with ThreadPoolExecutor(2) as pool:
            results=list(pool.map(run,['approve','withdraw']))
        self.assertEqual(sorted(results),[200,409])
        self.assertEqual(self.counts(), ('transferring',1,1) if results[0]==200 else ('withdrawn',1,0))



class GroupSync(unittest.TestCase):
    """Simple state oracle. The cloud worker and verifier are deliberately distinct."""
    def setUp(self):
        self.current = {'owner', 'old'}
        self.desired = {'owner', 'new'}
        self.status = 'queued'

    def handle(self, service, observed):
        if service == 'executor':
            self.status = 'running'
        elif service == 'verifier' and self.status in ('running', 'partial'):
            if observed == self.desired:
                self.current = observed.copy()
                self.status = 'verified'
            else:
                self.status = 'partial'
        else:
            raise PermissionError

    def test_partial_and_recovery(self):
        self.handle('executor', self.desired)
        self.assertEqual(self.status, 'running')
        self.handle('verifier', {'owner','old','new'})
        self.assertEqual(self.status, 'partial')
        self.assertEqual(self.current, {'owner','old'})
        self.handle('verifier', self.desired)
        self.assertEqual(self.current, {'owner','new'})
        self.assertEqual(self.status, 'verified')

    def test_untrusted_confirmation(self):
        with self.assertRaises(PermissionError):
            self.handle('employee', self.desired)
        self.assertEqual(self.current, {'owner','old'})

    def test_roster_invariants(self):
        def permitted(actor, add, remove):
            return (actor == 'owner' and bool(add or remove) and
                    not ('owner' in remove or add & remove or add & self.current)
                    and remove <= self.current and add <= {'new','other'})
        self.assertTrue(permitted('owner',{'new'},{'old'}))
        self.assertFalse(permitted('old',{'new'},set()))
        self.assertFalse(permitted('owner',set(),{'owner'}))
        self.assertFalse(permitted('owner',{'new'},{'new'}))
        self.assertFalse(permitted('owner',{'inactive'},set()))
