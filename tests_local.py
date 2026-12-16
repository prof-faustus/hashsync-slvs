"""Linux process integration with disposable authority state."""
import multiprocessing
import os
import socket
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

import hashsync_application as app
import hashsync_authority as auth
import hashsync_local as local
import hashsync_native as native
import hashsync_policy as policy
from hashsync_authority_client import AuthorityWallet


def worker(path, db, uid, ready):
    with auth.ReferenceAuthority(db, bytes(range(32))) as authority:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(path)
            listener.listen()
            ready.set()
            local.serve(listener, authority, {uid: b'fixture'})


@unittest.skipUnless(sys.platform == 'linux', 'Linux peer credentials required')
class LocalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(directory.cleanup)
        self.db = directory.name + '/state'
        self.path = directory.name + '/socket'
        self.transport = local.LocalTransport(self.path, os.getuid())
        self.wallet = AuthorityWallet(self.transport)

    def start(self, offset=0):
        ctx = multiprocessing.get_context('spawn')
        ready = ctx.Event()
        proc = ctx.Process(target=worker, args=(self.path, self.db, os.getuid()+offset, ready))
        proc.start()
        self.addCleanup(proc.join, 5)
        self.addCleanup(proc.kill)
        self.assertTrue(ready.wait(10))
        return proc

    def test_restart_with_restored_wallet(self):
        proc = self.start()
        d = self.wallet.allocate(scope=b'test', prefix=(7,), context=b'payment')
        self.assertEqual(self.wallet.describe(d.handle), d)
        coin = native.NativeCoin(app.OutPoint(bytes(32), 1), 500,
                                 policy.Key(d.public_key, d.b), bytes(32))
        tx = app.Transaction(2, (app.TxInput(coin.outpoint),), (app.TxOutput(490, b'Q'),))
        self.wallet.bind_native(d.handle, coin, observed_locking_script=coin.locking_script())
        snapshot = self.wallet.descriptors
        args = (d.handle, tx, 0, coin, b'first')
        sig = self.wallet.sign_native(*args)
        proc.kill()
        proc.join(5)
        self.assertFalse(proc.is_alive())
        os.unlink(self.path)
        self.start()
        restored = AuthorityWallet(self.transport, descriptors=snapshot)
        self.assertEqual(restored.recover_native(*args), sig)
        with self.assertRaises(auth.ConsumedKey):
            restored.sign_native(*args[:-1], b'second')

    def test_competing_clients(self):
        self.start()
        d = self.wallet.allocate(scope=b'test', role='oracle', context=b'delivery')
        args = (d.handle, b'event', b'yes')
        self.wallet.bind_oracle(*args)

        def attempt(i):
            wallet = AuthorityWallet(self.transport, descriptors=(d,))
            try:
                return i, wallet.sign_oracle(*args, bytes([i]))
            except auth.ConsumedKey:
                return None

        with ThreadPoolExecutor(4) as pool:
            winners = list(filter(None, pool.map(attempt, range(4))))
        self.assertEqual(len(winners), 1)
        i, sig = winners[0]
        self.assertEqual(self.wallet.recover_oracle(*args, bytes([i])), sig)

    def test_peer_checks(self):
        self.start()
        with self.assertRaises(PermissionError):
            local.LocalTransport(self.path, os.getuid()+1).status(bytes(32))
        with self.assertRaises(ValueError):
            self.transport._call('status', bytes(32).hex(), 'principal')
        d = self.wallet.allocate(scope=b'test', context=b'after')
        self.assertEqual(self.wallet.status(d.handle), 'allocated')

    def test_unlisted_client(self):
        self.start(1)
        with self.assertRaises((EOFError, ConnectionError)):
            self.wallet.allocate(scope=b'test', context=b'no')
