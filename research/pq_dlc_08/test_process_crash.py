"""Actual SIGKILL on private synthetic fixture children; inspect pinned SQLite on restart."""
import os
import signal
import unittest
from dataclasses import replace
from unittest.mock import patch
from custody import IndependentFence, VaultStore, CustodyError
import test_prepared_custody as fixture


@unittest.skipUnless(hasattr(os,'fork'), 'POSIX fork needed')
class Tests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.Integration('test_prepare_both_private');self.f.setUp();self.addCleanup(self.f.doCleanups)

    def killed(self, fn):
        pid=os.fork()
        if pid==0:
            try:
                fn()
            except BaseException:
                os._exit(90)
            os._exit(91)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)

    def reopen(self):
        f=self.f
        return f.new_adapter(store=VaultStore(f.store.path,IndependentFence(f.fence.path),f.p.binding))

    def test_kill_before_claim_leaves_refund(self):
        f=self.f
        self.killed(lambda: os.kill(os.getpid(),signal.SIGKILL))
        self.assertFalse(f.fence.status(f.p.binding)['claimed'])
        f.obs=replace(f.obs,height=f.p.expiry)
        a=self.reopen();a.finalize(f.f);a.release(f.f)
        self.assertEqual(f.sign_calls,1)

    def test_kill_inside_claimed_assembly_burns(self):
        f=self.f
        def die(c,s):
            if not f.fence.status(f.p.binding)['claimed']: os._exit(93)
            os.kill(os.getpid(),signal.SIGKILL)
        self.killed(lambda:f.new_adapter(assemble=die).finalize(f.r,fixture.SECRET))
        self.assertTrue(f.fence.status(f.p.binding)['claimed'])
        self.assertIsNone(f.fence.status(f.p.binding)['artifact_sha256'])
        a=self.reopen()
        with self.assertRaises(CustodyError): a.release(f.r)
        f.obs=replace(f.obs,height=f.p.expiry)
        with self.assertRaises(CustodyError): a.finalize(f.f)
        self.assertEqual(f.sign_calls,0)

    def test_kill_after_cache_before_seal(self):
        f=self.f
        def run():
            with patch.object(f.fence,'seal',side_effect=lambda *_:os.kill(os.getpid(),signal.SIGKILL)):
                f.adapter.finalize(f.r,fixture.SECRET)
        self.killed(run)
        self.assertTrue(f.fence.status(f.p.binding)['claimed'])
        self.assertIsNone(f.fence.status(f.p.binding)['artifact_sha256'])
        a=self.reopen();raw=a.release(f.r)
        self.assertEqual(raw,fixture.synthetic_artifact(f.p,f.r,fixture.SECRET))
        self.assertEqual(f.sign_calls,0)
        self.assertIsNotNone(f.fence.status(f.p.binding)['artifact_sha256'])
        self.assertEqual(a.release(f.r),raw)


if __name__=='__main__': unittest.main()
