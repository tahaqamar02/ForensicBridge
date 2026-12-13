"""Exercise engine setup safety and interpreter selection without network installs."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON312 = shutil.which('python3.12')
UV = shutil.which('uv')


@unittest.skipUnless(PYTHON312 and UV, 'Python 3.12 and uv required')
class EngineSetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'project with spaces'
        (self.root / 'scripts').mkdir(parents=True)
        shutil.copy2(ROOT / 'scripts/setup-engine.sh', self.root / 'scripts/setup-engine.sh')
        shutil.copy2(ROOT / 'scripts/engine-overrides.txt', self.root / 'scripts/engine-overrides.txt')
        self.bin = Path(self.temp.name) / 'bin'; self.bin.mkdir()
        self.write('cargo', '#!/bin/sh\nprintf "cargo %s\\n" "${TEST_CARGO_VERSION:-1.85.0}"\n')
        self.write('git', '''#!/bin/sh
if [ "$1" = clone ]; then mkdir -p "$4/.git"; exit 0; fi
if [ "$1" = -C ]; then
  case "$3" in
    checkout) exit 0 ;;
    status) [ "${TEST_DIRTY:-0}" = 1 ] && printf ' M tracked\\n'; exit 0 ;;
    rev-parse) case "$2" in
      */dfir-ogre) echo c48507b238e9a3e6b89af8863e46e0fc1a9b2faf ;;
      */dfir-ogre-plugin-windows) echo 1f9af43efc8d25a1195626adc83445c9b4d878bb ;;
      */dfir-ogre-common) echo 0720c6a5473dfffd646e13f8cf05cae223e95a1e ;;
    esac ;;
  esac
fi
''')
        self.write('uv', '''#!/bin/sh
if [ "$1" = venv ]; then exec "$TEST_REAL_UV" "$@"; fi
if [ "$1" = pip ]; then
  while [ "$1" != --python ]; do shift; done
  shift; dir=$(dirname "$1")
  printf '#!/bin/sh\\nexit 0\\n' > "$dir/dfir-ogre"
  chmod +x "$dir/dfir-ogre"
  exit 0
fi
exit 1
''')
        self.env = os.environ.copy()
        self.env.update({'PATH':str(self.bin)+os.pathsep+self.env['PATH'], 'TEST_REAL_UV':UV,
                         'FORENSICBRIDGE_ENGINE_PYTHON':PYTHON312,
                         'FORENSICBRIDGE_ENGINE_VENV':str(self.root/'vendor/engine-venv')})

    def write(self,name,content):
        path=self.bin/name;path.write_text(content);path.chmod(0o755)

    def run_setup(self, **extra):
        return subprocess.run(['bash',str(self.root/'scripts/setup-engine.sh')],env={**self.env,**extra},capture_output=True,text=True,timeout=60)

    def test_creates_python_312_environment_and_prints_quoted_build_command(self):
        result=self.run_setup()
        self.assertEqual(result.returncode,0,result.stderr)
        version=subprocess.check_output([str(self.root/'vendor/engine-venv/bin/python'),'-c','import sys; print(sys.version_info[:2])'],text=True).strip()
        self.assertEqual(version,'(3, 12)')
        self.assertTrue((self.root/'vendor/dfir-ogre-common/.git').is_dir())
        self.assertIn('project\\ with\\ spaces',result.stdout)
        self.assertIn('lib/python3.12/site-packages',result.stdout)

    def test_refuses_existing_environment_and_dirty_checkout(self):
        venv=self.root/'vendor/engine-venv';venv.mkdir(parents=True);(venv/'keep').write_text('preserve')
        result=self.run_setup()
        self.assertNotEqual(result.returncode,0);self.assertEqual((venv/'keep').read_text(),'preserve')
        shutil.rmtree(venv)
        (self.root/'vendor/dfir-ogre/.git').mkdir(parents=True)
        result=self.run_setup(TEST_DIRTY='1')
        self.assertNotEqual(result.returncode,0);self.assertIn('clean and at the pinned revision',result.stderr)
        self.assertFalse(venv.exists())

    def test_rejects_old_cargo_before_creating_vendor(self):
        result=self.run_setup(TEST_CARGO_VERSION='1.75.0')
        self.assertNotEqual(result.returncode,0);self.assertIn('too old',result.stderr)
        self.assertFalse((self.root/'vendor').exists())


if __name__ == '__main__':
    unittest.main()
