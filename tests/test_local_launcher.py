import importlib.util
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('private_launcher',PROJECT/'scripts/run-private-local.py')
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


class PrivateLauncherTests(unittest.TestCase):
    def test_creates_private_token_and_reuses_it(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'credentials'/'token'
            token=launcher.load_or_create_token(path)
            self.assertGreaterEqual(len(token),32)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            self.assertEqual(launcher.load_or_create_token(path),token)

    def test_rejects_unsafe_token_files_without_overwriting(self):
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp); path=directory/'token'; target=directory/'target'
            target.write_text('unchanged')
            path.symlink_to(target)
            with self.assertRaises(OSError):launcher.load_or_create_token(path)
            self.assertEqual(target.read_text(),'unchanged')
            path.unlink();path.write_text('valid-token-'*4);path.chmod(0o644)
            with self.assertRaises(ValueError):launcher.load_or_create_token(path)
            self.assertEqual(path.read_text(),'valid-token-'*4)
            path.chmod(0o600);path.write_text('short')
            with self.assertRaises(ValueError):launcher.load_or_create_token(path)
            self.assertEqual(path.read_text(),'short')

    def test_rejects_unprotected_or_symlinked_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);directory=root/'unsafe';directory.mkdir();directory.chmod(0o755)
            with self.assertRaises(ValueError):launcher.load_or_create_token(directory/'token')
            self.assertFalse((directory/'token').exists())
            directory.chmod(0o700);alias=root/'alias';alias.symlink_to(directory,target_is_directory=True)
            with self.assertRaises(ValueError):launcher.load_or_create_token(alias/'token')
            self.assertFalse((directory/'token').exists())

    def test_container_entrypoint_reads_only_private_regular_token(self):
        from forensicbridge.docker_entrypoint import token_from_file
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'token';path.write_text('a'*40+'\n');path.chmod(0o600)
            self.assertEqual(token_from_file(path),'a'*40)
            path.chmod(0o644)
            with self.assertRaises(ValueError):token_from_file(path)
            path.unlink();path.symlink_to('/dev/null')
            with self.assertRaises(OSError):token_from_file(path)

    @unittest.skipUnless(Path('/var/run/docker.sock').is_socket(),'Local Docker socket unavailable')
    def test_docker_launcher_rejects_insecure_existing_data_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);config=root/'.config'/'forensicbridge';config.mkdir(parents=True);(config/'local-api-token').write_text('synthetic-token')
            data=root/'data';data.mkdir();data.chmod(0o755)
            env={**os.environ,'HOME':str(root),'FORENSICBRIDGE_DATA_DIR':str(data),'FORENSICBRIDGE_OGRE_IMAGE':'synthetic-image'}
            result=subprocess.run(['bash',str(PROJECT/'scripts/run-docker.sh')],env=env,capture_output=True,text=True,timeout=10)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('Data directory must be owned',result.stderr)
            self.assertEqual(stat.S_IMODE(data.stat().st_mode),0o755)


if __name__ == '__main__':
    unittest.main()
