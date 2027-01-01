"""Check isolated codec selection against the real Go table definition."""
from pathlib import Path
import re
import subprocess
import unittest


here = Path(__file__).resolve().parent
helper = here.parent / "ndpi" / "wal-codec.sh"
ddl = re.search(r"const ddl = `([^`]+)`",
                (here.parents[3] / "internal/traffic/clickhouse.go").read_text())[1]


class CodecTest(unittest.TestCase):
    def shell(self, mode, schema=ddl, proof="", read=False):
        program = """
            set -eu
            source "$1"
            sql() { printf '%s' "$fixture"; }
            fixture=$4
            if [[ $5 == yes ]]; then
                gfw_codec_check "$2"
            else
                gfw_codec_ddl "$2" "$3"
            fi
        """
        return subprocess.run(["bash", "-c", program, "codec-test", str(helper), mode, schema,
                               proof, "yes" if read else "no"], capture_output=True, text=True)

    def test_only_selected_strings_change(self):
        for mode, flags in (("stock", (0, 0)), ("event", (1, 0)), ("flow", (0, 1)), ("ids", (1, 1))):
            with self.subTest(mode=mode):
                output = self.shell(mode)
                self.assertEqual(output.returncode, 0, output.stderr)
                expected = ddl
                for field, selected in zip(("event_id", "flow_id"), flags):
                    if selected:
                        expected = expected.replace(field+" String,", field+" String CODEC(ZSTD(1)),")
                self.assertEqual(output.stdout, expected)
                proof = f"GFW file db_codec\t{mode}\t28\t{sum(flags)}\t{flags[0]}\t{flags[1]}"
                self.assertEqual(self.shell(mode, proof=proof, read=True).returncode, 0)
                for bad in (proof+"\n"+proof, proof.replace("\t28", "\t27"), proof[:-1]+str(1-flags[1])):
                    self.assertNotEqual(self.shell(mode, proof=bad, read=True).returncode, 0)

    def test_no_silent_fallback(self):
        self.assertNotEqual(self.shell("bogus").returncode, 0)
        self.assertNotEqual(self.shell("stock", schema="invalid").returncode, 0)
        for field in ("event_id", "flow_id"):
            self.assertNotEqual(self.shell("ids", schema=ddl.replace(field, "different")).returncode, 0)
