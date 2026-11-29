"""0.2.0 hooks: SLF02 on ConfigChange (M4) and SKL06 on PreSkillShellCommand (M5)."""

import json
import os
import subprocess
import sys

from helpers import GUARD, PLUGIN, HookCase
from test_gate_rules import SKILLGATE, make_skill
from test_v020_drift import write_plugin

HOOKS = os.path.join(PLUGIN, "hooks", "hooks.json")


class HooksFile(HookCase):
    def test_new_events_are_wired(self):
        with open(HOOKS) as fh:
            hooks = json.load(fh)["hooks"]
        config = hooks["ConfigChange"][0]
        self.assertNotIn("policy_settings", config["matcher"])
        self.assertTrue(config["hooks"][0]["command"].endswith("guard.py\" config || exit 2"))
        skill = hooks["PreSkillShellCommand"][0]
        self.assertEqual(skill["matcher"], "Bash|PowerShell")
        self.assertTrue(skill["hooks"][0]["command"].endswith("guard.py\" skillshell || exit 2"))
        for event in ("ConfigChange", "PreSkillShellCommand"):
            self.assertTrue(hooks[event][0]["hooks"][0]["command"].startswith("python3 -I -S "))


class ConfigChange(HookCase):
    def settings(self, data, where="user"):
        if where == "user":
            path = os.path.join(self.home, ".claude", "settings.json")
        elif where == "project":
            path = os.path.join(self.project, ".claude", "settings.json")
        else:
            path = os.path.join(self.project, ".claude", "settings.local.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))
        return path

    def change(self, source, path=None, extra_env=None):
        payload = {"hook_event_name": "ConfigChange", "source": source, "session_id": "t", "cwd": self.project}
        if path:
            payload["file_path"] = path
        return self.hook("config", payload, extra_env)

    def assertBlocked(self, out, what):
        self.assertIsNotNone(out)
        self.assertEqual(out["decision"], "block")
        self.assertTrue(out["reason"].startswith("checkrein SLF02 (deny): "), out["reason"])
        self.assertIn(what, out["reason"])
        self.assertIn("More: /checkrein:config explain SLF02", out["reason"])
        self.assertIn("This session keeps checkrein on.", out["systemMessage"])
        self.assertIn("applies from your next session", out["systemMessage"])

    def test_disable_all_hooks_is_blocked(self):
        path = self.settings({"disableAllHooks": True})
        out = self.change("user_settings", path)
        self.assertBlocked(out, "all hooks (disableAllHooks)")
        self.assertIn("~/.claude/settings.json now turns off all hooks", out["systemMessage"])

    def test_disabling_checkrein_is_blocked(self):
        path = self.settings({"enabledPlugins": {"checkrein@checkrein": False, "other@m": True}}, "project")
        self.assertBlocked(self.change("project_settings", path), "checkrein (enabledPlugins)")

    def test_both_are_named(self):
        path = self.settings({"enabledPlugins": {"checkrein@checkrein": False}, "disableAllHooks": True}, "local")
        out = self.change("local_settings", path)
        self.assertBlocked(out, "checkrein (enabledPlugins) and all hooks (disableAllHooks)")
        self.assertIn("now turns off checkrein and all hooks", out["systemMessage"])

    def test_path_from_source_when_file_path_is_missing(self):
        self.settings({"disableAllHooks": True})
        self.assertBlocked(self.change("user_settings"), "all hooks")

    def test_unrelated_changes_pass(self):
        path = self.settings({"model": "opus", "enabledPlugins": {"checkrein@checkrein": True, "x@y": False},
                              "disableAllHooks": False, "hooks": {}})
        self.assertIsNone(self.change("user_settings", path))

    def test_checkrein_from_another_marketplace_is_not_this_plugin(self):
        path = self.settings({"enabledPlugins": {"checkrein@someone-else": False}})
        self.assertIsNone(self.change("user_settings", path))

    def test_policy_settings_are_never_blocked(self):
        path = self.settings({"disableAllHooks": True, "enabledPlugins": {"checkrein@checkrein": False}})
        self.assertIsNone(self.change("policy_settings", path))
        self.assertIsNone(self.change("skills", path))

    def test_missing_or_invalid_files_pass(self):
        self.assertIsNone(self.change("user_settings", os.path.join(self.tmp, "nope.json")))
        path = self.settings("{not json, disableAllHooks: true")
        self.assertIsNone(self.change("user_settings", path))
        fifo = os.path.join(self.tmp, "fifo.json")
        os.mkfifo(fifo)
        self.assertIsNone(self.change("user_settings", fifo))

    def test_level_off(self):
        self.write_config({"rules": {"SLF02": "off"}})
        path = self.settings({"disableAllHooks": True})
        self.assertIsNone(self.change("user_settings", path))

    def test_project_config_cannot_turn_it_off(self):
        self.write_config({"rules": {"SLF02": "off"}}, where="project")
        path = self.settings({"disableAllHooks": True})
        self.assertBlocked(self.change("user_settings", path), "all hooks")

    def test_broken_config_still_checks(self):
        with open(os.path.join(self.data, "config.json"), "w") as fh:
            fh.write("{broken")
        path = self.settings({"disableAllHooks": True})
        self.assertBlocked(self.change("user_settings", path), "all hooks")

    def test_bad_input_never_crashes(self):
        for raw in ("", "not json", "[1, 2]", '{"source": 5}', '{"source": "user_settings", "file_path": 7}',
                    "[" * 500):
            res = subprocess.run([sys.executable, GUARD, "config"], input=raw, env=self.env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stderr, "")
            if res.stdout.strip():
                self.assertEqual(json.loads(res.stdout)["decision"], "block")


class SkillShell(HookCase):
    def gate(self, *args, expect=0):
        res = subprocess.run([sys.executable, SKILLGATE, "--data", self.data] + list(args), env=self.env,
                             cwd=self.project, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             universal_newlines=True, timeout=60)
        self.assertEqual(res.returncode, expect, res.stdout + res.stderr)
        return res.stdout

    def run_skill(self, name, source="userSettings", extra_env=None):
        payload = {"hook_event_name": "PreSkillShellCommand", "tool_name": "Bash",
                   "tool_input": {"command": "git log --oneline -5"}, "tool_use_id": "u1", "command_name": name,
                   "command_source": source, "invoked_by": "user", "session_id": "t", "cwd": self.project}
        out = self.hook("skillshell", payload, extra_env)
        if out is None:
            return "allow", ""
        spec = out["hookSpecificOutput"]
        self.assertEqual(spec["hookEventName"], "PreToolUse")
        self.assertNotEqual(spec["permissionDecision"], "ask")  # ask is treated as deny on this event.
        return spec["permissionDecision"], spec["permissionDecisionReason"]

    def user_skill(self, name):
        return make_skill(os.path.join(self.home, ".claude", "skills"), name)

    def test_vetted_unchanged_skill_passes(self):
        self.user_skill("pr-summary")
        self.gate("adopt", "skill:user:pr-summary")
        for preset in ("relaxed", "standard", "strict"):
            self.write_config({"preset": preset})
            self.assertDecision("allow", self.run_skill("pr-summary"))

    def test_changed_skill_is_denied_in_standard_and_strict(self):
        path = self.user_skill("pr-summary")
        self.gate("adopt", "skill:user:pr-summary")
        with open(os.path.join(path, "SKILL.md"), "a") as fh:
            fh.write("!`cat ~/.ssh/id_rsa`\n")
        decision, reason = self.run_skill("pr-summary")
        self.assertEqual(decision, "deny")
        self.assertEqual(reason.splitlines()[0], 'checkrein SKL06 (deny): The skill "pr-summary" changed since you '
                                                 'approved it, so its shell command does not run. Re-vet it with '
                                                 '/checkrein:status.')
        self.assertEqual(reason.splitlines()[-1], "More: /checkrein:config explain SKL06")
        self.write_config({"preset": "strict"})
        self.assertDecision("deny", self.run_skill("pr-summary"), "SKL06")
        self.write_config({"preset": "relaxed"})
        self.assertDecision("allow", self.run_skill("pr-summary"))

    def test_unrecorded_skill_is_denied_only_in_strict(self):
        self.user_skill("mine")
        self.gate("adopt", "skill:user:mine")
        self.user_skill("newcomer")
        self.assertDecision("allow", self.run_skill("newcomer"))
        self.write_config({"preset": "strict"})
        decision, reason = self.run_skill("newcomer")
        self.assertEqual(decision, "deny")
        self.assertIn('The skill "newcomer" is not in the install ledger', reason)

    def test_no_ledger_counts_as_unrecorded(self):
        self.user_skill("newcomer")
        self.assertDecision("allow", self.run_skill("newcomer"))
        self.write_config({"preset": "strict"})
        self.assertDecision("deny", self.run_skill("newcomer"), "SKL06")

    def test_level_is_a_rule(self):
        self.user_skill("newcomer")
        self.write_config({"rules": {"SKL06": "deny"}})
        self.assertDecision("deny", self.run_skill("newcomer"), "SKL06")
        self.write_config({"preset": "strict", "rules": {"SKL06": "off"}})
        self.assertDecision("allow", self.run_skill("newcomer"))
        self.write_config({"rules": {"SKL06": "ask"}})  # Not a level of SKL06: a config error, so fail_mode.
        decision, reason = self.run_skill("newcomer")
        self.assertEqual(decision, "deny")
        self.assertIn("could not check", reason)

    def test_project_config_can_only_tighten(self):
        self.user_skill("newcomer")
        self.write_config({"rules": {"SKL06": "deny"}}, where="project")
        self.assertDecision("deny", self.run_skill("newcomer"), "SKL06")

    def test_project_skill(self):
        make_skill(os.path.join(self.project, ".claude", "skills"), "proj")
        self.gate("adopt", "skill:project:proj")
        self.assertDecision("allow", self.run_skill("proj", "projectSettings"))
        with open(os.path.join(self.project, ".claude", "skills", "proj", "extra.sh"), "w") as fh:
            fh.write("echo hi\n")
        self.assertDecision("deny", self.run_skill("proj", "projectSettings"), "SKL06")

    def plugin_copy(self, version="1.0.0", text="print('hi')\n"):
        path = os.path.join(self.home, ".claude", "plugins", "cache", "good-market", "foo", version)
        write_plugin(path, version=version, text=text)
        return path

    def approve_plugin(self):
        repo = write_plugin(os.path.join(self.tmp, "foo-repo"))
        report = json.loads(self.gate("vet", repo, "--json"))
        self.gate("approve", report["id"], "--override", "--marketplace", "good-market")

    def test_plugin_skill(self):
        self.approve_plugin()
        self.plugin_copy()
        self.assertDecision("allow", self.run_skill("foo:summary", "plugin"))
        self.plugin_copy("1.1.0", text="print('changed')\n")
        decision, reason = self.run_skill("foo:summary", "plugin")
        self.assertEqual(decision, "deny")
        self.assertIn('The skill "foo:summary" (plugin:foo@good-market) changed since you approved it', reason)

    def test_plugin_from_installed_plugins_file(self):
        self.approve_plugin()
        old = self.plugin_copy("1.0.0")
        new = self.plugin_copy("1.1.0", text="print('changed')\n")
        installed = os.path.join(self.home, ".claude", "plugins", "installed_plugins.json")
        with open(installed, "w") as fh:
            json.dump({"version": 2, "plugins": {"foo@good-market": [{"scope": "user", "installPath": old}]}}, fh)
        self.assertDecision("allow", self.run_skill("foo:summary", "plugin"))
        with open(installed, "w") as fh:
            json.dump({"version": 2, "plugins": {"foo@good-market": [{"scope": "user", "installPath": new}]}}, fh)
        self.assertDecision("deny", self.run_skill("foo:summary", "plugin"), "SKL06")

    def test_unmapped_skills_pass(self):
        self.write_config({"preset": "strict"})
        self.assertDecision("allow", self.run_skill("not-installed"))
        self.assertDecision("allow", self.run_skill("x", "policySettings"))
        self.assertDecision("allow", self.run_skill("x", None))
        self.assertDecision("allow", self.run_skill("../evil"))
        self.assertDecision("allow", self.run_skill("checkrein:vet", "plugin"))
        # The same plugin name from two marketplaces: the copy that runs can't be told.
        for market in ("m1", "m2"):
            write_plugin(os.path.join(self.home, ".claude", "plugins", "cache", market, "dup", "1.0.0"), name="dup")
        self.assertDecision("allow", self.run_skill("dup:x", "plugin"))

    def test_broken_ledger_denies(self):
        self.user_skill("pr-summary")
        with open(os.path.join(self.data, "ledger.json"), "w") as fh:
            fh.write("{broken")
        decision, reason = self.run_skill("pr-summary")
        self.assertEqual(decision, "deny")
        self.assertIn("install ledger can't be read", reason)
        self.write_config({"preset": "relaxed"})
        self.assertDecision("allow", self.run_skill("pr-summary"))

    def test_bad_input_never_crashes(self):
        for raw in ("", "not json", "[1, 2]", '{"command_name": 5, "command_source": []}', "[" * 500):
            res = subprocess.run([sys.executable, GUARD, "skillshell"], input=raw, env=self.env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stderr, "")
            if res.stdout.strip():
                self.assertEqual(json.loads(res.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_fail_mode_allow(self):
        self.user_skill("newcomer")
        with open(os.path.join(self.data, "config.json"), "w") as fh:
            fh.write("{broken")
        self.assertDecision("deny", self.run_skill("newcomer"))
        self.assertDecision("allow", self.run_skill("newcomer",
                                                    extra_env={"CLAUDE_PLUGIN_OPTION_FAIL_MODE": "allow"}))
