import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.model_settings import ModelSettings
from forensicbridge.provider import NVIDIA_BASE_URL, OpenAICompatibleProvider, ProviderConfig


class ModelSettingsTests(unittest.TestCase):
    def test_custom_key_is_owner_only_persistent_and_never_returned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fallback = ProviderConfig(api_key_env='FB_MODEL_TEST_KEY')
            with patch.dict(os.environ, {'FB_MODEL_TEST_KEY':'nvidia-test-key'}):
                settings = ModelSettings(root, fallback)
                self.assertEqual(settings.current().base_url, NVIDIA_BASE_URL)
                self.assertTrue(OpenAICompatibleProvider(settings.current()).availability()['credential_configured'])
                custom = settings.save('https://models.example/v1', 'test-model', 'custom-secret-key')
                self.assertIsNone(custom.api_key_env)
                self.assertEqual(OpenAICompatibleProvider(custom)._credential(), 'custom-secret-key')
                self.assertNotIn('custom-secret-key', json.dumps(settings.public()))
                self.assertNotIn('custom-secret-key', settings.path.read_text())
                keys = list(settings.key_dir.iterdir())
                self.assertEqual(len(keys), 1)
                self.assertEqual(stat.S_IMODE(keys[0].stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(settings.path.stat().st_mode), 0o600)
                self.assertEqual(OpenAICompatibleProvider(ModelSettings(root, fallback).current())._credential(), 'custom-secret-key')
                rotated = settings.save('https://models.example/v1', 'new-model', 'replacement-key')
                self.assertEqual(OpenAICompatibleProvider(rotated)._credential(), 'replacement-key')
                self.assertEqual(len(list(settings.key_dir.iterdir())), 1)
                cleared = settings.save('https://models.example/v1', 'new-model', clear_credential=True)
                self.assertFalse(OpenAICompatibleProvider(cleared).availability()['credential_configured'])
                self.assertEqual(list(settings.key_dir.iterdir()), [])
                other = settings.save('https://other.example/v1', 'other-model')
                self.assertFalse(OpenAICompatibleProvider(other).availability()['credential_configured'])
                self.assertEqual(list(settings.key_dir.iterdir()), [])
                restored = settings.save(NVIDIA_BASE_URL, fallback.model)
                self.assertEqual(OpenAICompatibleProvider(restored)._credential(), 'nvidia-test-key')

    def test_invalid_values_and_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as external:
            root = Path(directory)
            settings = ModelSettings(root, ProviderConfig(api_key_env=None))
            for url, key in [('http://models.example/v1','safe-key'),('https://models.example/v1','bad\nkey')]:
                with self.subTest(url=url,key=key), self.assertRaises(ValueError):
                    settings.save(url, 'model', key)
            self.assertFalse(settings.path.exists())
            settings.key_dir.symlink_to(Path(external), target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'owner-only'):
                settings.save('https://models.example/v1', 'model', 'safe-key')
            settings.key_dir.unlink()
            settings.path.symlink_to(Path(external) / 'secret')
            with self.assertRaises(ValueError):
                settings.current()

    def test_managed_credential_parent_symlink_is_rejected_on_restart(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as external:
            root = Path(directory)
            settings = ModelSettings(root, ProviderConfig(api_key_env=None))
            settings.save('https://models.example/v1', 'model', 'synthetic-key')
            settings.key_dir.rename(root / '.model-keys-original')
            settings.key_dir.symlink_to(Path(external), target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'owner-only'):
                ModelSettings(root, ProviderConfig(api_key_env=None)).current()


if __name__ == '__main__':
    unittest.main()
