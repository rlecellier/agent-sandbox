"""Launch cycle parts that need no Docker. python3 -I -m unittest discover tests"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agent_sandbox import launch  # noqa: E402

TOKEN = b"sk-ant-oat01-REALTOKEN-0123456789"


class Redact(unittest.TestCase):
    def write(self, data: bytes) -> str:
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "f"), "wb") as f:
            f.write(data)
        return d

    def test_token_across_chunks_is_redacted(self):
        for offset in (launch.CHUNK - 5, launch.CHUNK - len(TOKEN), launch.CHUNK, 3):
            data = b"x" * offset + TOKEN + b"y" * 50 + TOKEN
            d = self.write(data)
            self.assertTrue(launch.redact(d, TOKEN), offset)
            with open(os.path.join(d, "f"), "rb") as f:
                self.assertEqual(f.read(), data.replace(TOKEN, launch.REDACTED), offset)

    def test_clean_file_is_left_alone(self):
        d = self.write(b"nothing here" * 1000)
        self.assertFalse(launch.redact(d, TOKEN))


class Fetch(unittest.TestCase):
    def test_links_are_not_followed(self):
        src, dst = tempfile.mkdtemp(), tempfile.mkdtemp()
        secret = os.path.join(tempfile.mkdtemp(), "host-cat.txt")
        with open(secret, "w") as f:
            f.write("host cat")
        os.makedirs(os.path.join(src, "trace"))
        with open(os.path.join(src, "trace", "a.log"), "w") as f:
            f.write("trace")
        os.symlink(secret, os.path.join(src, "trace", "b.log"))
        os.symlink(secret, os.path.join(src, "access.log"))
        launch._fetch(os.path.join(src, "trace"), os.path.join(dst, "trace"))
        launch._fetch(os.path.join(src, "access.log"), os.path.join(dst, "squid.log"))
        self.assertEqual(os.listdir(os.path.join(dst, "trace")), ["a.log"])
        self.assertFalse(os.path.lexists(os.path.join(dst, "squid.log")))


class Env(unittest.TestCase):
    def test_nothing_inherited_for_compose(self):
        spec = launch.Spec(project="p", image="i", entry="/e", out_dir="/o", timeout=1, prepare_home=print)
        old = dict(os.environ)
        os.environ.update({"REAL_TOKEN": "x", "IN_DIR": "/home", "COMPOSE_ENV_FILES": "/x.env",
                           "CLAUDE_CODE_OAUTH_TOKEN": "x", "HOST_BAIT": "/etc/passwd"})
        try:
            env = launch.compose_env(spec, "/run")
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertEqual(env["REAL_TOKEN"], "")
        self.assertEqual(env["IN_DIR"], "/run/in")
        for k in ("COMPOSE_ENV_FILES", "CLAUDE_CODE_OAUTH_TOKEN", "HOST_BAIT"):
            self.assertNotIn(k, env)


if __name__ == "__main__":
    unittest.main()
