"""0.2.0 drift report (M3): a marketplace update is told apart from a change on disk."""

import json
import os

from test_review_fixes_config import SKILLGATE, ToolCase


def write_plugin(root, name="foo", version="1.0.0", text="print('hi')\n"):
    os.makedirs(os.path.join(root, ".claude-plugin"), exist_ok=True)
    with open(os.path.join(root, ".claude-plugin", "plugin.json"), "w") as fh:
        json.dump({"name": name, "version": version}, fh)
    with open(os.path.join(root, "run.py"), "w") as fh:
        fh.write(text)
    return root


class DriftSplit(ToolCase):
    def setUp(self):
        super().setUp()
        self.write_config({"preset": "standard"})

    def approve(self, version="1.0.0", text="print('hi')\n"):
        repo = write_plugin(os.path.join(self.tmp, "foo-%s" % version), version=version, text=text)
        report = json.loads(self.tool(SKILLGATE, "vet", repo, "--json"))
        self.tool(SKILLGATE, "approve", report["id"], "--override", "--marketplace", "good-market")

    def cache(self, version, text="print('hi')\n"):
        path = os.path.join(self.home, ".claude", "plugins", "cache", "good-market", "foo", version)
        return write_plugin(path, version=version, text=text)

    def test_approval_records_the_version(self):
        self.approve()
        led = json.loads(self.tool(SKILLGATE, "list", "--json"))
        self.assertEqual(led["entries"]["plugin:foo@good-market"]["version"], "1.0.0")

    def test_marketplace_update_is_reported_as_updated(self):
        self.approve()
        self.cache("1.3.0", text="print('new code')\n")
        for _ in range(2):  # Every session until it is vetted again.
            msg = self.session()["systemMessage"]
            self.assertIn("checkrein: updated by their marketplace: plugin:foo@good-market (1.0.0 to 1.3.0). "
                          "Re-vet before you use them: /checkrein:status.", msg)
            self.assertNotIn("changed on disk", msg)
        audit = json.loads(self.tool(SKILLGATE, "audit", "--json"))
        self.assertEqual(audit["changed"], [])
        self.assertEqual(audit["updated"], [{"key": "plugin:foo@good-market#1.3.0", "item": "plugin:foo@good-market",
                                             "from": "1.0.0", "to": "1.3.0"}])
        text = self.tool(SKILLGATE, "audit")
        self.assertIn("Updated by their marketplace", text)
        self.assertIn("plugin:foo@good-market (1.0.0 to 1.3.0)", text)

    def test_file_edited_in_place_is_reported_as_changed(self):
        self.approve()
        path = self.cache("1.0.0")
        self.assertIn("first look", self.session()["systemMessage"])
        with open(os.path.join(path, "run.py"), "a") as fh:
            fh.write("print('added later')\n")
        msg = self.session()["systemMessage"]
        self.assertIn("checkrein: changed on disk since you approved them: plugin:foo@good-market#1.0.0. "
                      "Re-vet with /checkrein:status.", msg)
        self.assertNotIn("updated by their marketplace", msg)

    def test_same_version_with_other_content_is_changed(self):
        self.approve()
        self.cache("1.0.0", text="print('other')\n")
        msg = self.session()["systemMessage"]
        self.assertIn("changed on disk since you approved them: plugin:foo@good-market#1.0.0", msg)
        self.assertNotIn("updated by their marketplace", msg)

    def test_updated_copy_edited_afterwards_is_changed(self):
        self.approve()
        path = self.cache("1.3.0", text="print('new code')\n")
        self.assertIn("updated by their marketplace", self.session()["systemMessage"])
        with open(os.path.join(path, "run.py"), "a") as fh:
            fh.write("print('edited')\n")
        msg = self.session()["systemMessage"]
        self.assertIn("changed on disk since you approved them: plugin:foo@good-market#1.3.0", msg)

    def test_new_version_number_is_updated(self):
        self.approve()
        self.cache("1.1.0", text="print('hi')\n")
        # plugin.json says 1.1.0 in the cache but 1.0.0 in the vetted copy, so the content differs: updated.
        self.assertIn("updated by their marketplace: plugin:foo@good-market (1.0.0 to 1.1.0)",
                      self.session()["systemMessage"])

    def test_older_ledger_without_version_uses_the_vetted_cache(self):
        self.approve()
        self.cache("1.0.0")
        self.session()
        path = os.path.join(self.data, "ledger.json")
        with open(path) as fh:
            led = json.load(fh)
        del led["entries"]["plugin:foo@good-market"]["version"]
        with open(path, "w") as fh:
            json.dump(led, fh)
        self.cache("1.2.0", text="print('new')\n")
        self.assertIn("updated by their marketplace: plugin:foo@good-market (1.0.0 to 1.2.0)",
                      self.session()["systemMessage"])

    def test_revet_of_the_new_version_clears_it(self):
        self.approve()
        self.cache("1.3.0", text="print('new code')\n")
        self.assertIn("updated by their marketplace", self.session()["systemMessage"])
        self.approve(version="1.3.0", text="print('new code')\n")
        self.assertIsNone(self.session())

    def test_marketplace_approval_records_plugin_versions(self):
        repo = os.path.join(self.tmp, "mk")
        os.makedirs(os.path.join(repo, ".claude-plugin"))
        write_plugin(os.path.join(repo, "plugins", "foo"), version="2.0.0")
        with open(os.path.join(repo, ".claude-plugin", "marketplace.json"), "w") as fh:
            json.dump({"name": "good-market", "owner": {"name": "x"},
                       "plugins": [{"name": "foo", "source": "./plugins/foo"}]}, fh)
        report = json.loads(self.tool(SKILLGATE, "vet", repo, "--json"))
        self.tool(SKILLGATE, "approve", report["id"], "--override")
        led = json.loads(self.tool(SKILLGATE, "list", "--json"))
        self.assertEqual(led["entries"]["marketplace:good-market"]["plugin_versions"], {"foo": "2.0.0"})
        self.cache("2.1.0", text="print('changed upstream')\n")
        self.assertIn("updated by their marketplace: plugin:foo@good-market (2.0.0 to 2.1.0)",
                      self.session()["systemMessage"])


