"""Command-line security boundaries: fixed profile, trusted key and explicit tests."""
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parent


class CommandLineTests(unittest.TestCase):
    def invoke(self,*args):
        return subprocess.run([sys.executable,str(ROOT/'bsv_script.py'),*args],
                              cwd=ROOT,capture_output=True,text=True,timeout=60)

    def test_no_silent_dynamic_owner_mode(self):
        result=self.invoke()
        self.assertEqual(result.returncode,2)
        self.assertNotIn('compile',result.stdout)

    def test_reduced_profile_requires_explicit_opt_in(self):
        result=self.invoke('--test','--rounds','4')
        self.assertEqual(result.returncode,2)
        self.assertIn('--allow-insecure-test-profile',result.stderr)
        self.assertNotIn('compile',result.stdout)

    def test_bad_keys_parameters_and_conflicting_modes_fail_before_compile(self):
        for args in (('--public-key','xyz'),('--public-key','ab'),
                     ('--test','--rounds','3'),('--test','--rounds','1024'),
                     ('--test','--public-key','00'*64)):
            with self.subTest(args=args):
                result=self.invoke(*args)
                self.assertEqual(result.returncode,2)
                self.assertNotIn('compile',result.stdout)

    def test_default_is_full_v2_with_explicit_trusted_key(self):
        with TemporaryDirectory() as directory:
            output=Path(directory)/'verifier.bsvscript'
            result=self.invoke('--public-key','42'*64,'--output',str(output))
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('profile v2 rounds 512 key mode fixed',result.stdout)
            self.assertEqual(output.stat().st_size,3721143)

    def test_explicit_small_self_test_checks_genuine_and_changed_messages(self):
        result=self.invoke('--test','--rounds','4','--allow-insecure-test-profile')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('profile v2 rounds 4 key mode fixed',result.stdout)
        self.assertIn('script verify True',result.stdout)
        self.assertIn('changed message False',result.stdout)


if __name__=='__main__':unittest.main(verbosity=2)
