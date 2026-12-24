import io
from base64 import b64encode
from unittest import TestCase
from tempfile import TemporaryDirectory

from logsource_mapping import *


class TestServiceFieldMappings(TestCase):
    def convert(self, detection, service="windefend", fields=None, logsource=None):
        channels = {
            "windefend": "Microsoft-Windows-Windows Defender/Operational",
            "security": "Security", "system": "System",
            "wmi": "Microsoft-Windows-WMI-Activity/Operational",
            "smbclient-connectivity": "Microsoft-Windows-SmbClient/Connectivity",
            "terminalservices-localsessionmanager": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        }
        obj = {"title": "Scoped service fields", "id": "e5b97fea-a1d2-4b88-bf29-cc98d3e7ef00",
               "logsource": {"product": "windows", "service": service}, "detection": detection}
        if fields is not None:
            obj["fields"] = fields
        ls = logsource or LogSource(None, service, channels[service], None)
        return LogsourceConverter("test.yml", {}, {}).convert_rule(obj, ls)

    def test_defender_5007_values_keep_modifiers(self):
        result = self.convert({"selection": {"EventID": 5007, "NewValue|contains|all": ["one", "two"],
                                             "OldValue|endswith": "three"}, "condition": "selection"})
        self.assertEqual(result["detection"]["selection"],
                         {"EventID": 5007, "New_Value|contains|all": ["one", "two"], "Old_Value|endswith": "three"})

    def test_separate_predicates_inherit_a_proven_5007_scope(self):
        detection = {"allowed_apps_key": {"EventID": 5007, "NewValue|contains": "AllowedApplications"},
                     "allowed_apps_path": {"NewValue|contains": ["\\Users\\Public\\", "\\Windows\\Temp\\"]},
                     "protected_folders": {"EventID": 5007, "OldValue|contains": "ProtectedFolders"},
                     "condition": "all of allowed_apps* or protected_folders"}
        converted = self.convert(detection)["detection"]
        self.assertIn("New_Value|contains", converted["allowed_apps_path"])
        self.assertIn("Old_Value|contains", converted["protected_folders"])

    def test_other_events_and_unproven_scopes_keep_original_value_fields(self):
        for event_id in [5001, 1116, [5007, 5001], "500*", None]:
            with self.subTest(event_id=event_id):
                selection = {"NewValue": "new", "OldValue": "old"}
                if event_id is not None:
                    selection["EventID"] = event_id
                result = self.convert({"selection": selection, "condition": "selection"})
                self.assertEqual(result["detection"]["selection"], selection)

    def test_mixed_event_branches_only_rename_the_5007_branch(self):
        result = self.convert({"config": {"EventID": 5007, "NewValue": "new"},
                               "other": {"EventID": 5001, "NewValue": "other"},
                               "condition": "config or other"})["detection"]
        self.assertIn("New_Value", result["config"])
        self.assertIn("NewValue", result["other"])

    def test_selector_alternatives_keep_their_own_event_scopes(self):
        result = self.convert({"selection": [{"EventID": 5007, "NewValue": "a"},
                                               {"EventID": 5001, "NewValue": "b"}],
                               "condition": "selection"})["detection"]["selection"]
        self.assertEqual(result, [{"EventID": 5007, "New_Value": "a"}, {"EventID": 5001, "NewValue": "b"}])

    def test_negated_event_constraint_does_not_enable_a_rule_wide_rename(self):
        for condition in ["not event and path", "not (event) and path", "path or event"]:
            with self.subTest(condition=condition):
                converted = self.convert({"event": {"EventID": 5007}, "path": {"NewValue": "test"},
                                          "condition": condition})["detection"]
                self.assertIn("NewValue", converted["path"])

    def test_and_or_precedence_and_parentheses(self):
        for condition, maps in [("event and path or other", False),
                                ("event and (path or other)", True),
                                ("(event and path) or (event and other)", True)]:
            with self.subTest(condition=condition):
                result = self.convert({"event": {"EventID": 5007}, "path": {"NewValue": "x"},
                                       "other": {"OldValue": "y"}, "condition": condition})["detection"]
                self.assertIn("New_Value" if maps else "NewValue", result["path"])

    def test_all_and_one_of_them(self):
        for condition, maps in [("all of them", True), ("1 of them", False), ("2 of them", False)]:
            with self.subTest(condition=condition):
                result = self.convert({"event": {"EventID": 5007}, "path": {"NewValue": "x"},
                                       "condition": condition})["detection"]
                self.assertIn("New_Value" if maps else "NewValue", result["path"])

    def test_source_and_process_names_apply_to_defender_including_exclusions(self):
        detection = {"selection": {"EventID": 1121, "SourceName": "AMSI"},
                     "filter": {"ProcessName|startswith": "C:\\Windows\\", "ProcessName|endswith": "svchost.exe"},
                     "condition": "selection and not filter"}
        result = self.convert(detection)["detection"]
        self.assertIn("Source_Name", result["selection"])
        self.assertIn("WindowsDefenderProcessName|startswith", result["filter"])
        self.assertIn("WindowsDefenderProcessName|endswith", result["filter"])

    def test_security_fields_are_not_globally_remapped(self):
        selection = {"EventID": 4657, "NewValue": "new", "OldValue": "old", "ProcessName": "reg.exe", "ProcessId": 0}
        result = self.convert({"selection": selection, "condition": "selection"}, service="security")
        self.assertEqual(result["detection"]["selection"], selection)

    def test_smb_address_and_unrelated_source_name_stay_literal(self):
        selection = {"EventID": 30804, "Address|startswith": "192.168.", "SourceName": "test", "ProcessName": "test.exe"}
        result = self.convert({"selection": selection, "condition": "selection"}, service="smbclient-connectivity")
        self.assertEqual(result["detection"]["selection"], selection)

    def test_nested_wmi_and_rdp_fields_are_left_for_hayabusa_lookup(self):
        for service, selection in [
            ("wmi", {"EventID": 5858, "Operation|contains|all": ["Win32_NTEventlogFile", "ClearEventLog"]}),
            ("wmi", {"EventID": 5859, "Provider": "SCM Event Provider", "Query": "select *", "User": "S-1-5-18", "PossibleCause": "Permanent"}),
            ("terminalservices-localsessionmanager", {"EventID": 21, "Address|contains": "16777216"}),
        ]:
            with self.subTest(service=service, selection=selection):
                result = self.convert({"selection": selection, "condition": "selection"}, service=service)
                self.assertEqual(result["detection"]["selection"], selection)

    def test_system_pid_requires_both_7045_and_scm(self):
        for event_id, provider, renamed in [(7045, "Service Control Manager", True),
                                            (7040, "Service Control Manager", False),
                                            (7045, "Another Provider", False), (7045, None, False)]:
            with self.subTest(event_id=event_id, provider=provider):
                selection = {"EventID": event_id, "ProcessId": 0}
                if provider:
                    selection["Provider_Name"] = provider
                result = self.convert({"selection": selection, "condition": "selection"}, service="system")
                self.assertIn("ExecutionProcessID" if renamed else "ProcessId", result["detection"]["selection"])

    def test_system_pid_inherits_separate_scm_and_event_constraints(self):
        result = self.convert({"event": {"EventID": 7045}, "provider": {"ProviderName": "Service Control Manager"},
                               "selection": {"ProcessId": 0}, "condition": "event and provider and selection"}, service="system")
        self.assertEqual(result["detection"]["selection"], {"ExecutionProcessID": 0})

    def test_mixed_channel_logsource_is_not_globally_remapped(self):
        ls = LogSource(None, "mixed", ["Security", "Microsoft-Windows-Windows Defender/Operational"], None)
        selection = {"EventID": 5007, "ProcessName": "x", "NewValue": "y"}
        result = self.convert({"selection": selection, "condition": "selection"}, logsource=ls)
        self.assertEqual(result["detection"]["selection"], selection)

    def test_fields_and_field_references_are_renamed_but_literals_and_selectors_are_not(self):
        result = self.convert({"NewValue": {"EventID": 5007, "NewValue|fieldref": "OldValue",
                                            "SourceName|equalsfield": "ProcessName", "CommandLine|contains": "NewValue"},
                               "condition": "NewValue"}, fields=["NewValue", "OldValue", "ProcessName", "CommandLine"])
        self.assertEqual(result["fields"], ["New_Value", "Old_Value", "WindowsDefenderProcessName", "CommandLine"])
        self.assertIn("NewValue", result["detection"])
        self.assertEqual(result["detection"]["NewValue"]["New_Value|fieldref"], "Old_Value")
        self.assertEqual(result["detection"]["NewValue"]["Source_Name|equalsfield"], "WindowsDefenderProcessName")
        self.assertEqual(result["detection"]["NewValue"]["CommandLine|contains"], "NewValue")
        self.assertEqual(result["detection"]["condition"], "windefend and NewValue")

    def test_legacy_aggregation_fields_are_renamed(self):
        result = self.convert({"selection": {"EventID": 5007, "NewValue|contains": "test"},
                               "condition": "selection | count(NewValue) by OldValue > 1"})
        self.assertIn("count(New_Value) by Old_Value", result["detection"]["condition"])

    def test_mixed_event_output_fields_retain_both_names(self):
        result = self.convert({"config": {"EventID": 5007, "NewValue": "new"},
                               "other": {"EventID": 5001, "NewValue": "other"},
                               "condition": "config or other"}, fields=["NewValue", "CommandLine"])
        self.assertEqual(result["fields"], ["NewValue", "New_Value", "CommandLine"])

    def test_unrelated_output_field_order_and_duplicates_are_preserved(self):
        fields = ["ServiceName", "EventID", "ServiceName"]
        result = self.convert({"selection": {"EventID": 7000}, "condition": "selection"}, service="system", fields=fields)
        self.assertEqual(result["fields"], fields)

    def test_mixed_event_aggregation_cannot_silently_count_the_wrong_field(self):
        with self.assertRaisesRegex(ValueError, "Mixed-event aggregation"):
            self.convert({"config": {"EventID": 5007, "NewValue": "new"},
                          "other": {"EventID": 5001, "NewValue": "other"},
                          "condition": "config or other | count(NewValue) > 1"})

    def test_mapping_collision_is_an_explicit_error(self):
        with self.assertRaisesRegex(ValueError, "mapping collision"):
            self.convert({"selection": {"EventID": 5007, "NewValue": "one", "New_Value": "two"}, "condition": "selection"})

    def test_key_comments_survive_conversion(self):
        rule = ruamel.yaml.YAML().load("""\
title: Comments
id: e5b97fea-a1d2-4b88-bf29-cc98d3e7ef00
logsource:
    product: windows
    service: windefend
detection:
    selection:
        EventID: 5007
        NewValue: test # important inline comment
    condition: selection
""")
        ls = LogSource(None, "windefend", "Microsoft-Windows-Windows Defender/Operational", None)
        result = LogsourceConverter("test.yml", {}, {}).convert_rule(rule, ls)
        output = StringIO()
        ruamel.yaml.YAML().dump(result, output)
        self.assertRegex(output.getvalue(), r"New_Value: test\s+# important inline comment")


class TestLogSourceMapper(TestCase):
    def test_create_service_map(self):
        res = create_service_map(create_obj(os.path.dirname(os.path.abspath(__file__)), "services-mapping.yaml")[0])
        self.assertEqual(len(res.keys()), 43)

    def test_create_category_map(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        service_to_channels = create_service_map(create_obj(script_dir, "services-mapping.yaml")[0])
        s1 = create_category_map(create_obj(script_dir, 'sysmon-category-mapping.yaml')[0], service_to_channels)
        s2 = create_category_map(create_obj(script_dir, 'builtin-category-mapping.yaml')[0], service_to_channels)
        s3 = create_category_map(create_obj(script_dir, 'services-mapping.yaml')[0], service_to_channels)
        s4 = merge_category_map(service_to_channels, [s1, s2, s3])
        self.assertEqual(len(s4), 77)
        self.assertEqual(len(s4["process_creation"]), 2)

    def test_build_out_path(self):
        sigma_path = "/hoge/sigma/builtin/security/sample.yml"
        base_dir = "/hoge/sigma"
        out_dir = "/hoge/hayabusa_rule"
        sysmon = True
        r = build_out_path(base_dir, out_dir, sigma_path, sysmon)
        self.assertEqual(r, "/hoge/hayabusa_rule/sysmon/security/sample.yml")
        sysmon = False
        r = build_out_path(base_dir, out_dir, sigma_path, sysmon)
        self.assertEqual(r, "/hoge/hayabusa_rule/builtin/security/sample.yml")

    def test_get_key(self):
        ls = LogSource(category="process_creation", service="sysmon", channel="hoge", event_id=1)
        self.assertEqual(ls.get_identifier_for_detection([]), "process_creation")

    def test_get_uniq_key(self):
        ls = LogSource(category="process_creation", service="sysmon", channel="hoge", event_id=1)
        self.assertEqual(ls.get_identifier_for_detection(["process_creation"]), "logsource_mapping_process_creation")

    def test_get_detection(self):
        ls = LogSource(category="process_creation", service="sysmon", channel="hoge", event_id=None)
        self.assertEqual(ls.get_detection(), {"Channel": "hoge"})

    def test_get_condition(self):
        ls = LogSource(category="process_creation", service="sysmon", channel="hoge", event_id=None)
        self.assertEqual(ls.get_condition("select1 and select2", [], dict()),
                         "process_creation and (select1 and select2)")

    def test_get_single_condition(self):
        ls = LogSource(category="process_creation", service="sysmon", channel="hoge", event_id=None)
        self.assertEqual(ls.get_condition("select", [], dict()), "process_creation and select")

    def test_get_aggregation_condition(self):
        ls = LogSource(category="process_creation", service="sysmon", channel="hoge", event_id=None)
        condition = "select | count(TargetUserName) by Workstation > 10"
        self.assertEqual(ls.get_condition(condition, [], dict()),
                         "(process_creation and select) | count(TargetUserName) by Workstation > 10")

    def test_get_aggregation_conversion_field_condition(self):
        ls = LogSource(category="process_creation", service="Security", channel="hoge", event_id=4688)
        condition = "select | count(Image) by Workstation > 10"
        self.assertEqual(ls.get_condition(condition, [], {"Image": "NewProcessName"}),
                         "(process_creation and select) | count(NewProcessName) by Workstation > 10")

    def test_multiline_condition_is_dumped_on_one_line(self):
        rule = """\
title: Multiline condition
logsource:
    category: process_creation
detection:
    selection_wevtutil_img:
        Image: wevtutil.exe
    selection_wevtutil_cli_clear:
        CommandLine: cl
    selection_logman_img:
        Image: logman.exe
    selection_logman_update:
        CommandLine: update
    selection_pwsh_img:
        Image: pwsh.exe
    selection_pwsh_cli:
        CommandLine: Set-EtwTraceProvider
    condition: |
        (selection_wevtutil_img and 1 of selection_wevtutil_cli_*)
        or (all of selection_logman_*)
        or (all of selection_pwsh_*)
"""
        logsource = LogSource(
            category="process_creation",
            service="sysmon",
            channel="Microsoft-Windows-Sysmon/Operational",
            event_id=1,
        )
        expected_condition = (
            "process_creation and ((selection_wevtutil_img and 1 of "
            "selection_wevtutil_cli_*) or (all of selection_logman_*) or "
            "(all of selection_pwsh_*))"
        )

        with TemporaryDirectory() as temp_dir:
            rule_path = Path(temp_dir, "rule.yml")
            rule_path.write_text(rule, encoding="utf-8")
            converter = LogsourceConverter(
                str(rule_path),
                {"process_creation": [logsource]},
                {"process_creation": {}},
            )

            converter.convert()
            _, output = converter.dump_yml("", temp_dir)[0]
            converted = list(ruamel.yaml.YAML().load_all(output))[0]

        self.assertEqual(converted["detection"]["condition"], expected_condition)
        self.assertNotIn("condition: |", output)

    def test_get_logsources(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        service2channel = create_service_map(create_obj(script_dir, "services-mapping.yaml")[0])
        sysmon_map = create_category_map(create_obj(script_dir, 'sysmon-category-mapping.yaml')[0], service2channel)
        win_audit_map = create_category_map(create_obj(script_dir, 'builtin-category-mapping.yaml')[0], service2channel)
        win_service_map = create_category_map(create_obj(script_dir, 'services-mapping.yaml')[0], service2channel)
        all_category_map = merge_category_map(service2channel, [sysmon_map, win_audit_map, win_service_map])
        process_creation_field_map = create_field_map("fieldmappings_process", create_obj(script_dir, 'builtin-category-mapping.yaml')[0])
        lc = LogsourceConverter("", all_category_map, process_creation_field_map, [])
        r = lc.get_logsources({"logsource": {"service": "sysmon"}})
        self.assertEqual(r[0].service, "sysmon")

    def test_get_logsources_raise_exception_if_not_supported_category(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        service2channel = create_service_map(create_obj(script_dir, "services-mapping.yaml")[0])
        sysmon_map = create_category_map(create_obj(script_dir, 'sysmon-category-mapping.yaml')[0], service2channel)
        win_audit_map = create_category_map(create_obj(script_dir, 'builtin-category-mapping.yaml')[0], service2channel)
        win_service_map = create_category_map(create_obj(script_dir, 'services-mapping.yaml')[0], service2channel)
        all_category_map = merge_category_map(service2channel, [sysmon_map, win_audit_map, win_service_map])
        process_creation_field_map = create_field_map("fieldmappings_process", create_obj(script_dir, 'builtin-category-mapping.yaml')[0])
        lc = LogsourceConverter("", all_category_map, process_creation_field_map, [])
        with self.assertRaises(Exception):
            lc.get_logsources({"logsource": {"service": "file_rename"}})

    def test_logsource_validate_security_4688(self):
        ls = LogSource(category="process_creation", event_id=4688, service="", channel="")
        self.assertFalse(ls.is_detectable({"selection": {"Image": "a.exe"}}))
        self.assertFalse(ls.is_detectable({"selection": {"ParentImage": "b.exe"}}))
        self.assertTrue(ls.is_detectable({"selection": {"NewProcessName": "a.exe" }}))
        self.assertTrue(ls.is_detectable({"selection": {"ParentProcessName": "b.exe" }}))
        self.assertTrue(ls.is_detectable({"selection": {"NewProcessName|contains": "c.exe" }}))
        self.assertTrue(ls.is_detectable({"selection": {'ParentProcessName|endswith': '\\winword.exe', 'NewProcessName|contains': '/l'}, 'condition': 'selection'}))

    def test_logsource_validate_security_4657(self):
        ls = LogSource(category="registry_set", event_id=4657, service="", channel="")
        self.assertFalse(ls.is_detectable({"selection": {"Image": "a.exe"}}))
        self.assertFalse(ls.is_detectable({"selection": {"Details": "foo"}}))
        self.assertTrue(ls.is_detectable({"selection": {"ProcessName": "a.exe" }}))
        self.assertTrue(ls.is_detectable({"selection": {"SubjectUserName": "foo" }}))
        self.assertTrue(ls.is_detectable({"selection": {"NewValue|contains": "c.exe" }}))
        self.assertTrue(ls.is_detectable({"selection": {'OperationType|endswith': '%%1904'}, 'condition': 'selection'}))


    def test_logsource_validate_sysmon_1(self):
        ls = LogSource(category="process_creation", event_id=1, service="", channel="")
        self.assertFalse(ls.is_detectable({"selection": {"NewProcessName": "a.exe"}}))
        self.assertFalse(ls.is_detectable({"selection": {"ParentProcessName": "b.exe"}}))
        self.assertTrue(ls.is_detectable({"selection": {"Image": "a.exe" }}))
        self.assertTrue(ls.is_detectable({"selection": {"ParentImage": "b.exe" }}))
        self.assertTrue(ls.is_detectable({"selection": {"Image|contains": "c.exe" }}))
        self.assertTrue(ls.is_detectable({'selection': {'Image|endswith': '\\winword.exe', 'CommandLine|contains': '/l'}, 'condition': 'selection'}))

    def test_logsource_validate_security_12(self):
        ls = LogSource(category="registry_set", event_id=12, service="", channel="")
        self.assertFalse(ls.is_detectable({"selection": {"ProcessName": "a.exe"}}))
        self.assertFalse(ls.is_detectable({"selection": {"NewValue": "foo"}}))
        self.assertTrue(ls.is_detectable({"selection": {"Image": "a.exe" }}))
        self.assertTrue(ls.is_detectable({"selection": {"Details": "foo" }}))
        self.assertTrue(ls.is_detectable({"selection": {"EventType": "CreateKey" }}))
        self.assertTrue(ls.is_detectable({"selection": {'TargetObject|endswith': 'software'}, 'condition': 'selection'}))

    def test_assign_uuid(self):
        original_uuid = "557e3885-7a7e-40b7-8b69-1e5e658ca1d1"
        inp = {"title": "X", "id": original_uuid, "related": [{"id": "a", "type": "similar"}]}
        res = assign_uuid_for_convert_rules(inp, "abc")
        self.assertEqual(res, {"title":"X", "id": "04428db4-0588-7e14-0c46-c99384f8fc4c", "related": [{'id': 'a', 'type': 'similar'}, {"id": original_uuid, "type": "derived"}]})

    def _registry_event_logsources(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        service2channel = create_service_map(create_obj(script_dir, "services-mapping.yaml")[0])
        sysmon_map = create_category_map(create_obj(script_dir, 'sysmon-category-mapping.yaml')[0], service2channel)
        win_audit_map = create_category_map(create_obj(script_dir, 'builtin-category-mapping.yaml')[0], service2channel)
        all_category_map = merge_category_map(service2channel, [sysmon_map, win_audit_map])
        registry_field_map = create_field_map("fieldmappings_registry", create_obj(script_dir, 'builtin-category-mapping.yaml')[0])
        field_map = {"registry_event": registry_field_map}
        return all_category_map["registry_event"], field_map

    def _azorult_rule(self):
        return {
            "title": "Registry Entries For Azorult Malware",
            "id": "f7f9ab88-7557-4a69-b30e-0a8f91b3a0e7",
            "logsource": {"product": "windows", "category": "registry_event"},
            "detection": {
                "selection": {
                    "EventID": [12, 13],
                    "TargetObject|contains": "SYSTEM\\",
                    "TargetObject|endswith": "\\services\\localNETService",
                },
                "condition": "selection",
            },
        }

    def test_registry_event_drops_incompatible_eventid_for_security(self):
        # A registry_event rule that hardcodes the Sysmon IDs 12/13 must not AND
        # them with the Security-log EventID 4657 (that can never match). The
        # Sysmon-only EventID should be dropped so the Security rule is usable,
        # while the Sysmon conversion keeps the overlapping EventID.
        logsources, field_map = self._registry_event_logsources()
        for ls in logsources:
            lc = LogsourceConverter("azorult.yml", {}, field_map)
            converted = lc.convert_rule(self._azorult_rule(), ls)
            if ls.event_id == 4657:  # Security
                self.assertIsNotNone(converted)
                self.assertNotIn("EventID", converted["detection"]["selection"])
                self.assertEqual(converted["detection"]["registry_event"]["EventID"], 4657)
                selection = converted["detection"]["selection"]
                self.assertRegex(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services", selection["ObjectName|re"])
                self.assertEqual(selection["ObjectName|endswith"], r"\services")
                self.assertEqual(selection["ObjectValueName"], "localNETService")
            else:  # Sysmon (12/13/14) overlaps 12/13, so it is kept
                self.assertIsNotNone(converted)
                self.assertEqual(converted["detection"]["selection"]["EventID"], [12, 13])


class CategoryConversion:
    @classmethod
    def setUpClass(cls):
        directory = os.path.dirname(os.path.abspath(__file__))
        services = create_service_map(create_obj(directory, "services-mapping.yaml")[0])
        native = create_obj(directory, "builtin-category-mapping.yaml")[0]
        cls.logs = merge_category_map(services, [
            create_category_map(create_obj(directory, "sysmon-category-mapping.yaml")[0], services),
            create_category_map(native, services),
        ])
        cls.fields = {}
        for categories, mapping in [
            (["registry_event", "registry_set", "registry_add", "registry_delete"], "registry"),
            (["process_creation"], "process"), (["network_connection"], "network"),
            (["wmi_event"], "wmi"),
        ]:
            for category in categories:
                cls.fields[category] = create_field_map("fieldmappings_" + mapping, native)

    def convert(self, detection, category="registry_event", service="security", fields=None):
        obj = {"title": "Event ID restriction regression", "id": "da57aa42-d688-43d4-a1bc-63f421b7a967",
               "logsource": {"product": "windows", "category": category}, "detection": detection}
        if fields is not None:
            obj["fields"] = fields
        logsource = next(ls for ls in self.logs[category] if ls.service == service)
        return LogsourceConverter("eventid-regression.yml", {}, self.fields).convert_rule(obj, logsource)


class TestWmiConsumers(CategoryConversion, TestCase):
    @staticmethod
    def binding(value, script=False, query="SELECT * FROM Example", name="Example"):
        # Representative 5861 MOF. The labels between instances may be localized.
        consumer, action = (("ActiveScriptEventConsumer", "ScriptText") if script else
                            ("CommandLineEventConsumer", "CommandLineTemplate"))
        return (
            'Filter: instance of __EventFilter { CreatorSID = {1, 2}; '
            f'Query = "{query}"; }};\nコンシューマー: instance of {consumer}\n'
            f'{{ Name = "{name}"; {action} = "{value}"; CreatorSID = {{1, 2}}; }};'
        )

    def native(self, selector):
        result = self.convert({"selection": selector, "condition": "selection"}, "wmi_event", "wmi")
        self.assertEqual(result["detection"]["wmi_event"], {
            "Channel": "Microsoft-Windows-WMI-Activity/Operational", "EventID": 5861,
        })
        return result["detection"]["selection"]

    def test_sysmon_requires_positive_destination_on_every_branch(self):
        action = {"Destination|contains": "WScript.Shell"}
        encoded = {"Destination|base64offset|contains": ["WriteProcessMemory"]}
        query = {"Query|contains": "Example"}
        for condition, selectors, expected in [
            ("action", {"action": [action, encoded]}, 20),
            ("action and not excluded", {"action": action, "excluded": query}, 20),
            ("1 of sel_*", {"sel_one": action, "sel_two": encoded}, 20),
            ("selection", {"selection": [action, query]}, [19, 20, 21]),
            ("action or query", {"action": action, "query": query}, [19, 20, 21]),
            ("query and not action", {"action": action, "query": query}, [19, 20, 21]),
            ("selection", {"selection": {"Destination|exists": "false"}}, [19, 20, 21]),
        ]:
            with self.subTest(condition=condition, selectors=selectors):
                result = self.convert(dict(selectors, condition=condition), "wmi_event", "sysmon")["detection"]
                self.assertEqual(result["wmi_event"]["EventID"], expected)
                self.assertEqual({k: result[k] for k in selectors}, selectors)

    def test_action_is_separate_from_filter_name_and_other_properties(self):
        regex = self.native({"Destination|contains": ["WScript.Shell", " -nop "]})["UserDataPossibleCause|re"]
        fake = r'instance of CommandLineEventConsumer { CommandLineTemplate = \"WScript.Shell\"; };'
        for script in (True, False):
            with self.subTest(script=script):
                self.assertRegex(self.binding('test -NOP option', script), regex)
                self.assertRegex(self.binding('foo \\";{}\\"\nWSCRIPT.SHELL', script), regex)
                self.assertNotRegex(self.binding("example", script, query=fake, name="WScript.Shell"), regex)
                self.assertNotRegex(self.binding("WScriptXSHELL", script), regex)
                truncated = self.binding("WScript.Shell", script).partition('Shell"')[0] + "Shell"
                self.assertNotRegex(truncated, regex)
        for source, replacement in [("CommandLineTemplate", "ExecutablePath"),
                                    ("CommandLineTemplate", "ScriptText"),
                                    ("CommandLineEventConsumer", "OtherConsumer")]:
            self.assertNotRegex(self.binding("WScript.Shell").replace(source, replacement), regex)
        self.assertNotRegex(self.binding("WScript.Shell", True).replace("ScriptText", "ScriptFileName"), regex)

    def test_all_terms_match_the_same_action_in_any_order(self):
        terms = ["new-object", "net.webclient", ".downloadfile"]
        selectors = self.native([{"Destination|contains|all": terms}, {"Destination|contains": "example"}])
        regexes = selectors[0]["UserDataPossibleCause|all|re"]
        self.assertEqual(len(regexes), 3)
        self.assertIn("UserDataPossibleCause|re", selectors[1])
        hit = self.binding(".DownloadFile\nNew-Object Net.WebClient")
        split = self.binding("new-object", name=".downloadfile", query="net.webclient")
        self.assertTrue(all(re.search(pattern, hit) for pattern in regexes))
        self.assertFalse(all(re.search(pattern, split) for pattern in regexes))

    def test_encoded_actions_match_all_three_offsets_case_sensitively(self):
        indicators = ["WriteProcessMemory", "This program cannot be run in DOS mode",
                      "This program must be run under Win32"]
        regex = self.native({"Destination|base64offset|contains": indicators})["UserDataPossibleCause|re"]
        for indicator in indicators:
            for offset in range(3):
                with self.subTest(indicator=indicator, offset=offset):
                    text = b64encode(b"x" * offset + indicator.encode() + b"tail").decode()
                    self.assertRegex(self.binding(text, script=True), regex)
                    self.assertNotRegex(self.binding(text.swapcase()), regex)
                    self.assertNotRegex(self.binding("example", query=text), regex)

    def test_match_boundaries_escaping_and_exclusions(self):
        exact = self.native({"Destination": "Example"})["UserDataPossibleCause|re"]
        self.assertRegex(self.binding("EXAMPLE"), exact)
        self.assertNotRegex(self.binding("EXAMPLE suffix"), exact)
        self.assertNotRegex(self.binding("prefix EXAMPLE"), exact)
        selection = {"Destination|startswith": 'start "a"'}
        excluded = {"Destination|endswith|cased": r'\End'}
        rule = {"selection": selection, "excluded": excluded, "condition": "selection and not excluded"}
        result = self.convert(rule, "wmi_event", "wmi", ["Computer", "Destination"])
        self.assertEqual(result["fields"], ["UserDataPossibleCause", "Computer"])
        detection = result["detection"]
        self.assertEqual(detection["condition"], "wmi_event and (selection and not excluded)")
        start = detection["selection"]["UserDataPossibleCause|re"]
        end = detection["excluded"]["UserDataPossibleCause|re"]
        self.assertRegex(self.binding(r'START \"a\" test'), start)
        self.assertNotRegex(self.binding(r'prefix START \"a\"'), start)
        self.assertRegex(self.binding(r'path\\End'), end)
        self.assertNotRegex(self.binding(r'path\\End suffix'), end)
        self.assertNotRegex(self.binding(r'path\\end'), end)

    def test_unsafe_native_predicates_do_not_fall_back_to_the_entire_binding(self):
        for selector in [
            {"Destination|re": "abc"}, {"Destination|contains": "*abc*"},
            {"Destination|contains|base64offset": "abc"},
            {"Destination|contains": ["abc", None]}, {"Destination|exists": True},
            {"Destination|contains": "abc", "Destination|startswith": "def"},
            {"Destination|fieldref": "Computer"}, {"Computer|fieldref": "Destination"},
            {"Operation": "Deleted"}, {"Query|contains": "example"},
        ]:
            with self.subTest(selector=selector):
                rule = {"selection": selector, "condition": "selection"}
                self.assertIsNone(self.convert(rule, "wmi_event", "wmi"))
                self.assertIsNotNone(self.convert(rule, "wmi_event", "sysmon"))
        rule = {"selection": {"Destination|contains": "a"}, "exclude": {"User": "SYSTEM"},
                "condition": "selection and not exclude"}
        self.assertIsNone(self.convert(rule, "wmi_event", "wmi"))
        rule = {"selection": {"Destination|contains": "a"}, "condition": "selection | count() by Destination > 1"}
        self.assertIsNone(self.convert(rule, "wmi_event", "wmi"))


class TestCategoryEventIDRestrictions(CategoryConversion, TestCase):
    def test_source_id_is_removed_only_when_target_supplies_its_equivalent(self):
        for ids in [13, "13", [13], ["12", "13"], [12, 13, 14]]:
            with self.subTest(ids=ids):
                result = self.convert({"selection": {"EventID": ids, "TargetObject|endswith": "\\malware"},
                                       "condition": "selection"})["detection"]
                self.assertEqual(result["registry_event"]["EventID"], 4657)
                self.assertEqual(result["selection"], {"ObjectValueName": "malware"})

    def test_sysmon_subsets_are_preserved_including_their_original_types(self):
        for ids in [12, 13, 14, [12, 13], ["12", "13"], [12, 13, 14]]:
            with self.subTest(ids=ids):
                result = self.convert({"selection": {"EventID": ids, "TargetObject|endswith": "\\malware"},
                                       "condition": "selection"}, service="sysmon")["detection"]
                self.assertEqual(result["selection"]["EventID"], ids)

    def test_correct_security_id_is_not_removed(self):
        for ids in [4657, "4657", [4657], [13, 4657]]:
            with self.subTest(ids=ids):
                result = self.convert({"selection": {"EventID": ids, "TargetObject|endswith": "\\malware"},
                                       "condition": "selection"})["detection"]
                self.assertEqual(result["selection"]["EventID"], ids)

    def test_service_specific_event_ids_remain_unchanged(self):
        for service, channel, ids in [("security", "Security", [4657, 4697]),
                                      ("system", "System", 7045),
                                      ("windefend", DEFENDER_CHANNEL, 5007),
                                      ("wmi", "Microsoft-Windows-WMI-Activity/Operational", 5859)]:
            with self.subTest(service=service):
                obj = {"title": "Native IDs", "id": "da57aa42-d688-43d4-a1bc-63f421b7a967",
                       "logsource": {"product": "windows", "service": service},
                       "detection": {"selection": {"EventID": ids}, "condition": "selection"}}
                ls = LogSource(None, service, channel, None)
                result = LogsourceConverter("native.yml", {}, {}).convert_rule(obj, ls)
                self.assertEqual(result["detection"]["selection"]["EventID"], ids)

    def test_negative_filters_keep_unrepresentable_ids(self):
        for ids in [12, 14, 9999, [12, 14]]:
            with self.subTest(ids=ids):
                result = self.convert({"selection": {"TargetObject|contains": "malware"},
                                       "filter": {"EventID": ids, "TargetObject|contains": "benign"},
                                       "condition": "selection and not filter"})["detection"]
                self.assertEqual(result["filter"], [{"EventID": ids, "ObjectName|contains": "benign"},
                                                    {"EventID": ids, "ObjectValueName|contains": "benign"}])

    def test_representable_negative_filter_keeps_its_remaining_predicates(self):
        result = self.convert({"selection": {"TargetObject|contains": "malware"},
                               "filter": {"EventID": 13, "TargetObject|contains": "benign"},
                               "condition": "selection and not filter"})["detection"]
        self.assertEqual(result["filter"], [{"ObjectName|contains": "benign"}, {"ObjectValueName|contains": "benign"}])

    def test_event_only_selectors_and_filters_do_not_become_empty_maps(self):
        for ids, expected in [(13, 4657), ("13", 4657), ([12, 13], [4657])]:
            with self.subTest(ids=ids):
                result = self.convert({"selection": {"EventID": ids}, "condition": "selection"})
                self.assertEqual(result["detection"]["selection"], {"EventID": expected})
        result = self.convert({"selection": {"TargetObject|contains": "malware"},
                               "filter": {"EventID": 13}, "condition": "selection and not filter"})
        self.assertEqual(result["detection"]["filter"], {"EventID": 4657})

    def test_reverse_registry_conversion_preserves_the_narrower_value_set_scope(self):
        result = self.convert({"selection": {"EventID": 4657, "TargetObject|contains": "malware"},
                               "condition": "selection"}, service="sysmon")["detection"]
        self.assertEqual(result["registry_event"]["EventID"], [12, 13, 14])
        self.assertEqual(result["selection"]["EventID"], 13)

    def test_unsupported_positive_restrictions_skip_instead_of_broadening(self):
        for ids in [12, 14, [12, 14], 9999]:
            with self.subTest(ids=ids):
                self.assertIsNone(self.convert({"selection": {"EventID": ids, "TargetObject|contains": "malware"},
                                                "condition": "selection"}))

    def test_or_branches_do_not_broaden_or_discard_a_valid_alternative(self):
        for detection in [
            {"creation": {"EventID": 12, "TargetObject|contains": "creation"},
             "value": {"EventID": 13, "TargetObject|contains": "value"}, "condition": "creation or value"},
            {"creation": {"EventID": 12, "TargetObject|contains": "creation"},
             "value": {"EventID": 13, "TargetObject|contains": "value"}, "condition": "1 of *"},
        ]:
            with self.subTest(condition=detection["condition"]):
                result = self.convert(detection)["detection"]
                self.assertEqual(result["creation"], [{"EventID": 12, "ObjectName|contains": "creation"},
                                                      {"EventID": 12, "ObjectValueName|contains": "creation"}])
                self.assertEqual(result["value"], [{"ObjectName|contains": "value"},
                                                   {"ObjectValueName|contains": "value"}])
        result = self.convert({"selection": [{"EventID": 12, "TargetObject|contains": "creation"},
                                             {"EventID": 13, "TargetObject|contains": "value"}],
                               "condition": "selection"})["detection"]
        self.assertEqual(result["selection"], [{"EventID": 12, "ObjectName|contains": "creation"},
                                               {"EventID": 12, "ObjectValueName|contains": "creation"},
                                               {"ObjectName|contains": "value"}, {"ObjectValueName|contains": "value"}])

    def test_unknown_ids_in_a_mixed_list_are_not_silently_removed(self):
        result = self.convert({"selection": {"EventID": [13, 9999], "TargetObject|contains": "malware"},
                               "condition": "selection"})["detection"]
        self.assertEqual([branch["EventID"] for branch in result["selection"]], [[4657, 9999], [4657, 9999]])

    def test_nonliteral_and_modified_eventid_tests_are_preserved(self):
        for key, value in [("EventID", "13*"), ("EventID|re", "^13$"),
                           ("EventID|gte", 12), ("EventID|fieldref", "OtherID")]:
            with self.subTest(key=key):
                result = self.convert({"selection": {key: value, "TargetObject|contains": "malware"},
                                       "condition": "selection"})["detection"]
                self.assertEqual([branch[key] for branch in result["selection"]], [value, value])

    def test_other_supported_cross_log_ids_and_correct_target_ids(self):
        for category, service, source, target, predicate in [
            ("process_creation", "security", 1, 4688, {"Image|endswith": "\\malware.exe"}),
            ("process_creation", "sysmon", 4688, 1, {"Image|endswith": "\\malware.exe"}),
            ("network_connection", "security", 3, 5156, {"SourceIp": "192.0.2.1"}),
            ("network_connection", "sysmon", 5156, 3, {"SourceIp": "192.0.2.1"}),
            ("wmi_event", "wmi", 21, 5861, {"Destination|contains": "malware"}),
        ]:
            with self.subTest(category=category, service=service):
                detection = {"selection": {"EventID": source, **predicate}, "condition": "selection"}
                result = self.convert(detection, category, service)["detection"]
                self.assertEqual(result[category]["EventID"], target)
                self.assertNotIn("EventID", result["selection"])
                detection["selection"]["EventID"] = target
                result = self.convert(detection, category, service)["detection"]
                self.assertEqual(result["selection"]["EventID"], target)

    def test_wmi_registration_subsets_are_not_widened_to_binding_events(self):
        for ids in [19, 20, [19, 20]]:
            with self.subTest(ids=ids):
                detection = {"selection": {"EventID": ids, "Destination|contains": "malware"}, "condition": "selection"}
                self.assertIsNone(self.convert(detection, "wmi_event", "wmi"))
        result = self.convert({"selection": {"EventID": 5861, "Destination|contains": "malware"},
                               "condition": "selection"}, "wmi_event", "sysmon")["detection"]
        self.assertEqual(result["selection"]["EventID"], 21)

    def test_category_selector_name_collision_and_aggregation(self):
        for condition in ["registry_event", "registry_event | count() by TargetObject > 3"]:
            with self.subTest(condition=condition):
                result = self.convert({"registry_event": {"EventID": [12, 13], "TargetObject|contains": "malware"},
                                       "condition": condition})["detection"]
                self.assertEqual(result["logsource_mapping_registry_event"]["EventID"], 4657)
                self.assertTrue(all("EventID" not in branch for branch in result["registry_event"]))
                self.assertIn("logsource_mapping_registry_event and registry_event", result["condition"])

    def test_input_detection_is_not_mutated_and_unrestricted_rule_stays_unrestricted(self):
        detection = {"selection": {"TargetObject|contains": "malware"}, "condition": "selection"}
        original = copy.deepcopy(detection)
        result = self.convert(detection)["detection"]
        self.assertEqual(detection, original)
        self.assertEqual(result["selection"], [{"ObjectName|contains": "malware"},
                                               {"ObjectValueName|contains": "malware"}])


class TestSecurityRegistryValues(CategoryConversion, TestCase):
    def native(self, selection, category="registry_set"):
        return self.convert({"selection": selection, "condition": "selection"}, category)["detection"]

    def test_exact_pairs_cannot_cross_match(self):
        result = self.native({"TargetObject": [r"HKLM\Software\A\One", r"HKLM\Software\A\Two",
                                               r"HKU\S-1-5-18\Software\B\Three"],
                              "Details": "DWORD (0x00000001)", "Image|endswith": r"\reg.exe"})
        self.assertEqual(result["registry_set"], {"Channel": "Security", "EventID": 4657,
                                                  "OperationType": ["%%1904", "%%1905"]})
        common = {"ProcessName|endswith": r"\reg.exe", "NewValueType": "%%1876", "NewValue": "1"}
        self.assertEqual(result["selection"], [
            {**common, "ObjectName": r"\REGISTRY\MACHINE\Software\A", "ObjectValueName": ["One", "Two"]},
            {**common, "ObjectName": r"\REGISTRY\USER\S-1-5-18\Software\B", "ObjectValueName": "Three"},
        ])

    def test_name_only_and_qualified_suffixes(self):
        for suffix, expected in [
            (r"\Start", {"ObjectValueName": "Start"}),
            ("Start", {"ObjectValueName|endswith": "Start"}),
            ("(Default)", {"ObjectValueName": ""}),
            (r"\Policy\Start", {"ObjectName|endswith": r"\Policy", "ObjectValueName": "Start"}),
            (r"\Shell\open\command\(Default)", {"ObjectName|endswith": r"\Shell\open\command", "ObjectValueName": ""}),
            (r"\Paths\C:\Program Files\App\app.exe", {"ObjectName|endswith": r"\Paths",
                                                       "ObjectValueName": r"C:\Program Files\App\app.exe"}),
        ]:
            with self.subTest(suffix=suffix):
                self.assertEqual(self.native({"TargetObject|endswith": suffix})["selection"], expected)

    def test_contains_may_cross_the_key_name_boundary(self):
        result = self.native({"TargetObject|contains": r"\Winlogon\Shell", "Details|contains": "test"})
        self.assertEqual(result["selection"], [
            {"ObjectName|contains": r"\Winlogon\Shell", "NewValue|contains": "test"},
            {"ObjectName|endswith": r"\Winlogon", "ObjectValueName|startswith": "Shell", "NewValue|contains": "test"},
        ])

    def test_all_requires_every_fragment_in_each_alternative(self):
        selection = {"TargetObject|contains|all": ["\\Windows NT\\CurrentVersion\\",
                                                   "\\Image File Execution Options\\", r"\GlobalFlag"]}
        branches = self.native(selection)["selection"]
        self.assertEqual(len(branches), 2)
        self.assertEqual(branches[0]["ObjectName|contains"], r"\GlobalFlag")
        self.assertEqual(branches[1]["ObjectValueName|startswith"], "GlobalFlag")
        for branch in branches:
            # A trailing separator can be part of the key or precede the value name.
            patterns = branch["ObjectName|all|re"]
            self.assertEqual(len(patterns), 2)
            self.assertRegex(r"\Windows NT\CurrentVersion\More", patterns[0])
            self.assertRegex(r"\Image File Execution Options", patterns[1])
            self.assertNotRegex(r"\Image File Execution OptionsBackup", patterns[1])

    def test_control_sets_are_bounded_and_literal_punctuation_is_escaped(self):
        selection = {"TargetObject|startswith": "hklm\\System\\CurrentControlSet\\Services\\App.1\\",
                     "TargetObject|endswith": r"\ImagePath"}
        result = self.native(selection)["selection"]
        self.assertEqual(result["ObjectValueName"], "ImagePath")
        pattern = result["ObjectName|re"]
        base = r"\REGISTRY\MACHINE\SYSTEM"
        for key in [r"\ControlSet001\Services\App.1", r"\ControlSet012\Services\App.1\Child",
                    r"\currentcontrolset\services\APP.1"]:
            self.assertRegex(base + key, pattern)
        for key in [r"\ControlSet01\Services\App.1", r"\ControlSet1234\Services\App.1",
                    r"\ControlSet00x\Services\App.1", r"\CurrentControlSet2\Services\App.1",
                    r"\ControlSet001\Services\AppX1", r"\ControlSet001\Services\App.10"]:
            self.assertNotRegex(base + key, pattern)
        self.assertNotRegex(r"\REGISTRY\USER\SYSTEM\ControlSet001\Services\App.1", pattern)
        exact = self.native({"TargetObject": r"HKLM\SYSTEM\ControlSet002\Services\App\Start"})
        self.assertEqual(exact["selection"]["ObjectName"], base + r"\ControlSet002\Services\App")

    def test_dword_is_typed_decimal_and_mixed_alternatives_remain_separate(self):
        for modifier in ["", "|contains", "|endswith", "|startswith"]:
            with self.subTest(modifier=modifier):
                result = self.native({"Details" + modifier: "DWORD (0x00000d3d)"})
                self.assertEqual(result["selection"], {"NewValueType": "%%1876", "NewValue": "3389"})
        result = self.native({"Details": ["DWORD (0x00000000)", "DWORD (0xFFFFFFFF)", "text", "(Empty)"]})
        self.assertEqual(result["selection"], [{"NewValueType": "%%1876", "NewValue": ["0", "4294967295"]},
                                               {"NewValue": ["text", ""]}])
        for text in ["1", "DWORD (0x100000000)", "example DWORD (0x00000001)"]:
            self.assertEqual(self.native({"Details": text})["selection"], {"NewValue": text})

    def test_sysmon_placeholders(self):
        self.assertEqual(self.native({"Details": "Binary Data"})["selection"], {"NewValueType": "%%1875"})
        self.assertEqual(self.native({"Details|startswith": "DWORD"})["selection"], {"NewValueType": "%%1876"})
        self.assertEqual(self.native({"Details|contains": "(Empty)"})["selection"], {"NewValue": ""})

    def test_filter_alternatives_and_native_operation_types(self):
        original = {"selection": {"TargetObject|endswith": r"\PortNumber", "EventType": "SetValue"},
                    "filter_main": [{"Details": "DWORD (0x00000D3D)"}, {"Details": 3389}],
                    "condition": "selection and not 1 of filter_*"}
        result = self.convert(original)["detection"]
        self.assertEqual(result["selection"], {"ObjectValueName": "PortNumber", "OperationType": ["%%1904", "%%1905"]})
        self.assertEqual(result["filter_main"], [{"NewValueType": "%%1876", "NewValue": "3389"}, {"NewValue": 3389}])
        self.assertEqual(result["condition"], "registry_event and (selection and not 1 of filter_*)")
        self.assertEqual(self.native({"EventType": "DeleteValue"}, "registry_event")["selection"],
                         {"OperationType": "%%1906"})
        operations = self.native({"EventType": ["SetValue", "DeleteValue"]}, "registry_event")
        self.assertEqual(operations["selection"], {"OperationType": ["%%1904", "%%1905", "%%1906"]})

    def test_only_security_value_categories_change(self):
        selection = {"TargetObject": r"HKLM\System\CurrentControlSet\Services\App\Start",
                     "Details": "DWORD (0x00000002)"}
        detection = {"selection": selection.copy(), "condition": "selection"}
        fields = ["Image", "TargetObject", "Details"]
        native = self.convert(detection, "registry_set", fields=fields)
        sysmon = self.convert(detection, "registry_set", "sysmon", fields)
        self.assertEqual(detection["selection"], selection)
        self.assertEqual(sysmon["detection"]["selection"], selection)
        self.assertEqual(sysmon["fields"], fields)
        self.assertCountEqual(native["fields"], ["ProcessName", "ObjectName", "ObjectValueName", "NewValue"])
        direct = {"ObjectName": r"\REGISTRY\MACHINE\SOFTWARE\Example", "NewValue": "DWORD (0x00000001)"}
        self.assertEqual(self.native(direct)["selection"], direct)
        key = {"TargetObject": r"HKLM\Software\Example", "EventType": "CreateKey"}
        self.assertEqual(self.native(key, "registry_add")["selection"]["ObjectName"], r"\REGISTRY\MACHINE\Software\Example")
        self.assertNotIn("ObjectValueName", self.native(key, "registry_event")["selection"])

    def test_regex_and_field_references_are_not_interpreted_as_literal_paths(self):
        result = self.native({"TargetObject|re": r"(?i)\\Services\\[^\\]+\\Start$",
                              "Details|fieldref": "OldValue"})
        self.assertEqual(result["selection"], {"ObjectName|re": r"(?i)\\Services\\[^\\]+\\Start$",
                                               "NewValue|fieldref": "OldValue"})

    def test_conflicts_and_excessive_expansion_do_not_emit_partial_rules(self):
        for selection in [{"TargetObject|endswith": r"\Start", "ObjectValueName": "Other"},
                          {"TargetObject|startswith": "HKLM\\Software\\Example\\", "TargetObject|re": "app$"},
                          {"Details|contains": "DWORD (0x00000001)", "Details": "text"},
                          {"TargetObject|contains|all": [f"item{n}" for n in range(20)]}]:
            with self.subTest(selection=selection), self.assertLogs(level="ERROR"):
                result = self.convert({"selection": selection, "condition": "selection"})
                self.assertIsNone(result)


class TestCategoryFieldReferences(CategoryConversion, TestCase):
    def process(self, selection, service="security"):
        detection = {"selection": selection, "condition": "selection"}
        return self.convert(detection, "process_creation", service)["detection"]["selection"]

    def test_referenced_field_is_renamed_like_the_key(self):
        # SigmaHQ bafd07c6-3ea5-454a-b4be-058fbb073de7: Security 4688 has no ParentImage.
        self.assertEqual(self.process({"Image|fieldref": "ParentImage"}),
                         {"NewProcessName|fieldref": "ParentProcessName"})

    def test_every_field_reference_modifier_is_covered(self):
        for modifiers in ["fieldref", "equalsfield", "startswithfield", "endswithfield",
                          "fieldref|endswith", "fieldref|startswith", "fieldref|contains"]:
            with self.subTest(modifiers=modifiers):
                self.assertEqual(self.process({"Image|" + modifiers: "ParentImage"}),
                                 {"NewProcessName|" + modifiers: "ParentProcessName"})

    def test_lists_of_referenced_fields_are_renamed(self):
        self.assertEqual(self.process({"Image|fieldref": ["ParentImage", "CommandLine", "User"]}),
                         {"NewProcessName|fieldref": ["ParentProcessName", "CommandLine", "SubjectUserName"]})

    def test_reference_from_a_field_that_keeps_its_name(self):
        self.assertEqual(self.process({"CommandLine|endswithfield": "Image"}),
                         {"CommandLine|endswithfield": "NewProcessName"})

    def test_referenced_field_names_are_not_treated_as_literal_values(self):
        # ProcessId and IntegrityLevel literals are rewritten for 4688; a field name is not
        # such a literal, and ParentProcessId -> ProcessId must not chain to NewProcessId.
        self.assertEqual(self.process({"ProcessId|fieldref": "ParentProcessId"}),
                         {"NewProcessId|fieldref": "ProcessId"})
        self.assertEqual(self.process({"ParentProcessId|equalsfield": "ProcessId"}),
                         {"ProcessId|equalsfield": "NewProcessId"})
        self.assertEqual(self.process({"IntegrityLevel|fieldref": "TokenElevationType"}),
                         {"MandatoryLabel|fieldref": "TokenElevationType"})

    def test_literal_values_that_look_like_field_names_are_unchanged(self):
        self.assertEqual(self.process({"Image|endswith": "ParentImage", "CommandLine|contains": ["Image", "User"]}),
                         {"NewProcessName|endswith": "ParentImage", "CommandLine|contains": ["Image", "User"]})

    def test_sysmon_rule_keeps_the_sysmon_field_names(self):
        self.assertEqual(self.process({"Image|fieldref": "ParentImage"}, "sysmon"),
                         {"Image|fieldref": "ParentImage"})

    def test_references_in_filters_and_selector_lists_are_renamed(self):
        result = self.convert({"selection": [{"Image|fieldref": "ParentImage"}, {"CommandLine|fieldref": "Image"}],
                               "filter": {"ParentImage|equalsfield": "Image"},
                               "condition": "selection and not filter"}, "process_creation")["detection"]
        self.assertEqual(result["selection"], [{"NewProcessName|fieldref": "ParentProcessName"},
                                               {"CommandLine|fieldref": "NewProcessName"}])
        self.assertEqual(result["filter"], {"ParentProcessName|equalsfield": "NewProcessName"})

    def test_other_mapped_categories_rename_references_with_their_own_mapping(self):
        result = self.convert({"selection": {"SourceIp|fieldref": "DestinationIp", "SourcePort|equalsfield": "DestinationPort"},
                               "condition": "selection"}, "network_connection")["detection"]
        self.assertEqual(result["selection"], {"SourceAddress|fieldref": "DestAddress",
                                               "SourcePort|equalsfield": "DestPort"})

    def test_input_detection_is_not_mutated(self):
        detection = {"selection": {"Image|fieldref": ["ParentImage"]}, "condition": "selection"}
        original = copy.deepcopy(detection)
        self.convert(detection, "process_creation")
        self.assertEqual(detection, original)

    def test_converted_rule_file_references_the_security_parent_field(self):
        rule = """\
title: Potential Executable Run Itself As Sacrificial Process
id: bafd07c6-3ea5-454a-b4be-058fbb073de7
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|fieldref: ParentImage
    filter_main_path:
        Image|startswith:
            - 'C:\\Program Files\\'
            - 'C:\\Program Files (x86)\\'
    condition: selection and not 1 of filter_*
level: low
"""
        with TemporaryDirectory() as temp_dir:
            rule_path = Path(temp_dir, "rule.yml")
            rule_path.write_text(rule, encoding="utf-8")
            converter = LogsourceConverter(str(rule_path), self.logs, self.fields)
            converter.convert()
            outputs = {Path(path).parent.name: output for path, output in converter.dump_yml("", temp_dir)}

        self.assertEqual(set(outputs), {"sysmon", "builtin"})
        self.assertIn("NewProcessName|fieldref: ParentProcessName\n", outputs["builtin"])
        self.assertNotIn("ParentImage", outputs["builtin"])
        self.assertIn("Image|fieldref: ParentImage\n", outputs["sysmon"])


class TestCommentsAndQuotes(CategoryConversion, TestCase):
    """A converted rule keeps the comments and quotes of the Sigma rule (issue #2)."""

    def dump(self, rule, category="process_creation", service="security"):
        logsource = next(ls for ls in self.logs[category] if ls.service == service)
        with TemporaryDirectory() as temp_dir:
            path = Path(temp_dir, "rule.yml")
            path.write_text(rule, encoding="utf-8")
            converter = LogsourceConverter(str(path), {category: [logsource]}, self.fields)
            converter.convert()
            return converter.dump_yml("", temp_dir)[0][1]

    @staticmethod
    def section(output, start, end):
        return output[output.index(start):output.index(end)]

    def test_comment_under_detection_and_quotes_survive_field_renames(self):
        rule = """\
title: Ping and copy
id: ded2b07a-d12f-4284-9b76-653e37b6c8b0
logsource:
    category: process_creation
    product: windows
detection:
    # Note: about Sysmon
    selection_cmd:
        - Image|endswith: '\\cmd.exe'
        - OriginalFileName: 'Cmd.Exe'
    selection_action:
        CommandLine|contains|all:
            - 'ping' # Covers "ping" and "ping.exe"
            - "copy "
    condition: all of selection_*
"""
        expected = """\
detection:
    process_creation:
        EventID: 4688
        Channel: Security
    # Note: about Sysmon
    selection_cmd:
        - NewProcessName|endswith: '\\cmd.exe'
        - OriginalFileName: 'Cmd.Exe'
    selection_action:
        CommandLine|contains|all:
            - 'ping' # Covers "ping" and "ping.exe"
            - "copy "
    condition: process_creation and (all of selection_*)
"""
        self.assertEqual(self.section(self.dump(rule), "detection:", "ruletype:"), expected)

    def test_renamed_fields_keep_their_place_and_comments(self):
        rule = """\
title: Renamed fields
id: 0d2b2a35-55a3-4d6c-8a43-6a1f4a3c9e01
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\a.exe' # image
        # about the parent
        ParentImage: 'C:\\b.exe' # parent
        CommandLine|contains: x
    condition: selection
"""
        expected = """\
    selection:
        NewProcessName|endswith: '\\a.exe' # image
        # about the parent
        ParentProcessName: 'C:\\b.exe' # parent
        CommandLine|contains: x
"""
        self.assertEqual(self.section(self.dump(rule), "    selection:", "    condition:"), expected)

    def test_top_level_comments_stay_with_their_lines(self):
        rule = """\
# A comment above the rule
title: Top level # title
id: 10fb649c-3600-4d37-b1e6-56ea90bb7e09 # Privileged groups
status: test
tags:
    - attack.execution # tactic
    # about the logsource
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'x'
    condition: selection
fields:
    - Image # the binary
# Raise the level once the false positive rate is known
level: medium
"""
        output = self.dump(rule, service="sysmon")
        self.assertTrue(output.startswith("# A comment above the rule\ntitle: Top level # title\nid: "))
        self.assertRegex(output, r"\nid: [0-9a-f-]{36} # Privileged groups\n")
        self.assertIn("""\
tags:
    - attack.execution # tactic
    - sysmon
    # about the logsource
logsource:
""", output)
        self.assertIn("""\
fields:
    - Image # the binary
# Raise the level once the false positive rate is known
level: medium
""", output)

    def test_registry_values_keep_their_comments_and_quotes(self):
        rule = """\
title: Registry comments
id: 4b1fc5a4-0b7c-4c5f-9b62-0c7f2f3c5a11
logsource:
    category: registry_set
    product: windows
detection:
    # heading
    selection:
        TargetObject|endswith: '\\Control\\Foo\\Bar' # target
        # about the details
        Details:
            # first value
            - 'DWORD (0x00000001)' # one
            # under one
            - 'DWORD (0x00000002)' # two
        # about the image
        Image|endswith: '\\x.exe' # image
    filter:
        TargetObject|endswith:
            - '\\A\\Foo' # a
            - '\\B\\Bar' # b
        Details|contains:
            # written once
            - 'evil'
    condition: selection and not filter
"""
        expected = """\
    # heading
    selection:
        ObjectName|endswith: '\\Control\\Foo'
        ObjectValueName: 'Bar' # target
        # about the details
        # first value
        NewValueType: '%%1876'
        NewValue:
            - '1' # one
            # under one
            - '2' # two
        # about the image
        ProcessName|endswith: '\\x.exe' # image
    filter:
        - ObjectName|endswith: '\\A'
          ObjectValueName: 'Foo' # a
          NewValue|contains:
              # written once
              - 'evil'
        - ObjectName|endswith: '\\B'
          ObjectValueName: 'Bar' # b
          NewValue|contains:
              - 'evil'
"""
        output = self.dump(rule, category="registry_set")
        self.assertEqual(self.section(output, "    # heading", "    condition:"), expected)

    def test_rewritten_values_keep_the_original_quotes(self):
        rule = """\
title: Rewritten values
id: 7d0e4a0c-7c1e-4f0a-9d55-3d8c1c2b4e21
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        IntegrityLevel: 'High'
        ProcessId: 1234
    condition: 'selection'
"""
        output = self.dump(rule)
        self.assertIn("        MandatoryLabel: 'S-1-16-12288'\n", output)
        self.assertIn("        NewProcessId: '0x4d2'\n", output)
        self.assertIn("    condition: 'process_creation and selection'\n", output)

    def test_reordered_and_removed_entries_keep_their_comments(self):
        rule = """\
title: Reordered entries
id: 5c1d7e3a-2b4f-4a6c-8d9e-0f1a2b3c4d5e
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        EventID: 4688 # creation
        # about the image
        Image|endswith: '\\ping.exe'
    condition: selection
fields:
    - CommandLine # the arguments
    - Image # the binary
# about the level
level: low
"""
        sysmon = self.dump(rule, service="sysmon")
        self.assertIn("""\
    selection:
        # about the image
        Image|endswith: '\\ping.exe'
""", sysmon)
        security = self.dump(rule)
        # Converted fields come first and keep their own comments.
        self.assertIn("""\
fields:
    - NewProcessName # the binary
    - CommandLine # the arguments
# about the level
level: low
""", security)

    def test_comments_that_introduce_a_key_stay_above_it(self):
        rule = """\
title: Moved keys
id: 3e2d1c0b-9a8f-4e7d-8c6b-5a4f3e2d1c0b
name: moved_keys
related:
    - id: 11111111-1111-1111-1111-111111111111
      type: similar # older rule
# about the status
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: x
    condition: selection
level: low
# end of the rule
"""
        output = self.dump(rule)
        self.assertIn("""\
      type: similar # older rule
    - id: 3e2d1c0b-9a8f-4e7d-8c6b-5a4f3e2d1c0b
      type: derived
name: moved_keys
# about the status
status: test
""", output)
        self.assertTrue(output.endswith("level: low\nruletype: Sigma\n# end of the rule\n"))
        self.assertTrue(self.dump(rule, service="sysmon").endswith(
            "level: low\ntags:\n    - sysmon\nruletype: Sigma\n# end of the rule\n"))

    def test_correlation_rules_keep_their_comments(self):
        rule = """\
# correlation header
title: Many pings
name: many_pings
correlation:
    type: event_count
    rules:
        - ping_rule # the base rule
    timespan: 5m
    condition:
        gte: 10
---
title: Ping
id: 0f3c2b7a-6d1e-4c5b-9a8f-7e6d5c4b3a21
name: ping_rule
logsource:
    category: process_creation
    product: windows
detection:
    # heading
    selection:
        Image|endswith: '\\ping.exe' # the binary
    condition: selection
"""
        output = self.dump(rule)
        self.assertTrue(output.startswith("# correlation header\ntitle: Many pings\n"))
        self.assertIn("        - ping_rule # the base rule\n", output)
        self.assertIn("""\
    # heading
    selection:
        NewProcessName|endswith: '\\ping.exe' # the binary
""", output)

    def test_the_source_rule_is_not_changed(self):
        rule = """\
title: Source unchanged
id: 2f6a3b8e-1d4c-4a7b-8e9f-0a1b2c3d4e5f
logsource:
    category: process_creation
    product: windows
detection:
    # heading
    selection:
        Image: 'a.exe' # image
    condition: selection
"""
        obj = create_obj(None, self._write(rule), preserve_quotes=True)[0]
        before = self._yaml(obj)
        for service in ("sysmon", "security"):
            logsource = next(ls for ls in self.logs["process_creation"] if ls.service == service)
            LogsourceConverter("rule.yml", {}, self.fields).convert_rule(obj, logsource)
        self.assertEqual(self._yaml(obj), before)

    def _write(self, rule):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name, "rule.yml")
        path.write_text(rule, encoding="utf-8")
        return str(path)

    @staticmethod
    def _yaml(obj):
        stream = io.StringIO()
        yaml = ruamel.yaml.YAML()
        yaml.dump(obj, stream)
        return stream.getvalue()
