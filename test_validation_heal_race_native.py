"""Negative admission checks; synthetic files never constitute native evidence."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.validation_heal import race_native as suite
from scripts.validation_heal import race_native_evidence as consumer
from scripts.validation_heal import race


SOURCE = '6afdec9fe1b0b88007f2e5b445c19bf73d51d3ca'
HELPER = 'a' * 40
CASE = 'heal.race-unversioned-overwrite'
CANDIDATE = {'source_sha': SOURCE, 'package_sha256': 'b' * 64}


class RaceNativeTests(unittest.TestCase):
    def test_new_source_g01_requires_exact_bundle_and_other_race_cases_remain_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            proof = race.native_preflight(CANDIDATE, HELPER, CASE, root)
            self.assertTrue(proof['requiredNativeSubsetPassed'])
            with self.assertRaises(ValueError): race.native_preflight(CANDIDATE, HELPER, CASE, '')
            for case in race.CASE_IDS[1:]:
                with self.subTest(case=case), self.assertRaises(ValueError):
                    race.native_preflight(CANDIDATE, HELPER, case, root)
            self.assertIsNone(race.native_preflight({'source_sha': race.REFERENCE['candidateCommit']}, HELPER, CASE, ''))
            self.assertFalse(race.complete_results([], CASE))
        shell = Path('scripts/validation_heal/run_case.sh').read_text()
        self.assertLess(shell.index('${driver}" preflight'), shell.index('(bootstrap)'))
        self.assertIn('[ "${driver}" = nolock.py ]', shell)

    def test_source_specific_settings_keep_exact_types_selectors_and_lock_policy(self):
        reference = race.source_contract(CANDIDATE, CASE)
        value = {'httpStatus': 200, 'response': {'summary': 'running', 'settings': copy.deepcopy(reference['effective'])}}
        self.assertEqual(race.settings(value, reference), reference['effective'])
        for key, changed in [('nolock', True), ('pool', 0), ('set', 0), ('recursive', 1), ('readRepair', True)]:
            rejected = copy.deepcopy(value)
            rejected['response']['settings'][key] = changed
            with self.subTest(key=key), self.assertRaises(ValueError): race.settings(rejected, reference)

    def test_a_registered_historical_owner_subset_cannot_certify_the_full_version_put_case(self):
        case = 'heal.race-versioned-put'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            subset = consumer.verify(root, CANDIDATE, HELPER, case)
            self.assertEqual(subset['requiredRegressionLabels'], ['versioned-read-repair-lock-owner'])
            self.assertTrue(subset['requiredNativeSubsetPassed'])
            with patch.dict(race.NATIVE_RUNTIME, {SOURCE: {'reference': race.NATIVE_REFERENCE, 'cases': (case,)}}):
                with self.assertRaisesRegex(ValueError, 'case-specific native commit group is incomplete'):
                    race.native_preflight(CANDIDATE, HELPER, case, root)

    def test_runtime_case_opt_in_does_not_change_the_exact_source_or_enable_other_native_groups(self):
        wrong_source = copy.deepcopy(race.NATIVE_REFERENCE)
        wrong_source['candidateCommit'] = 'e' * 40
        for reference, case in [(wrong_source, CASE)]:
            with self.subTest(case=case), patch.dict(race.NATIVE_RUNTIME, {SOURCE: {'reference': reference, 'cases': (case,)}}):
                with self.assertRaisesRegex(ValueError, 'race candidate/case contract is not reviewed'):
                    race.native_preflight(CANDIDATE, HELPER, case, '/never-used')
        case = 'heal.race-multipart-complete-abort'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); self.fixture(root)
            with patch.dict(race.NATIVE_RUNTIME, {SOURCE: {'reference': race.NATIVE_REFERENCE, 'cases': (case,)}}):
                with self.assertRaises(ValueError):
                    race.native_preflight(CANDIDATE, HELPER, case, root)

    def test_version_source_admits_only_three_complete_native_groups_without_executing_artifacts(self):
        source = race.VERSION_CANDIDATE
        candidate = {**CANDIDATE, 'source_sha': source}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, source=source)
            with patch.object(suite.subprocess, 'run', side_effect=AssertionError('must not execute native artifacts')):
                for case in race.CASE_IDS[:3]:
                    with self.subTest(case=case):
                        proof = race.native_preflight(candidate, HELPER, case, root)
                        self.assertEqual(proof['candidateCommit'], source)
                        self.assertEqual(proof['requiredRegressionLabels'], race.FULL_NATIVE_GROUPS[case])
                        self.assertTrue(proof['requiredNativeSubsetPassed'])
                        self.assertFalse(proof['wholeCasePassClaimed'])
                        self.assertFalse(proof['canonicalCasePassClaimed'])
                for case in race.CASE_IDS[3:]:
                    with self.subTest(case=case), self.assertRaises(ValueError):
                        race.native_preflight(candidate, HELPER, case, root)

    def test_marker_source_requires_the_complete_four_mutation_group_and_keeps_later_cases_closed(self):
        source = race.MARKER_CANDIDATE
        candidate = {**CANDIDATE, 'source_sha': source}
        case = 'heal.race-markers-and-batch-delete'
        contract = suite.contract_for(source)
        label = 'marker-and-batch-delete-final-rename'
        self.assertEqual(contract['cases'][case], [label])
        self.assertEqual(len(contract['regressions'][label]['milestones']), 24)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, source=source)
            with patch.object(suite.subprocess, 'run', side_effect=AssertionError('must not execute artifacts')):
                for selected in race.CASE_IDS[:4]:
                    proof = race.native_preflight(candidate, HELPER, selected, root)
                    self.assertEqual(proof['requiredRegressionLabels'], race.FULL_NATIVE_GROUPS[selected])
                    self.assertTrue(proof['requiredNativeSubsetPassed'])
                    self.assertFalse(proof['wholeCasePassClaimed'])
                    self.assertFalse(proof['canonicalCasePassClaimed'])
                for selected in race.CASE_IDS[4:]:
                    with self.subTest(case=selected), self.assertRaises(ValueError):
                        race.native_preflight(candidate, HELPER, selected, root)
            summary = root / 'native-evidence/race-native-results.json'
            value = json.loads(summary.read_text())
            value['results'] = [row for row in value['results'] if row['label'] != label]
            self.write(summary, value)
            with self.assertRaisesRegex(ValueError, 'omit or duplicate'):
                race.native_preflight(candidate, HELPER, case, root)

    def test_multipart_native_source_collects_all_ten_events_without_enabling_incomplete_runtime(self):
        source = '09fb813a003e7964bd1b893efb7446a3c41bd3bf'
        candidate = {**CANDIDATE, 'source_sha': source}
        case = 'heal.race-multipart-complete-abort'
        label = 'multipart-continue-complete-abort-final-rename'
        contract = suite.contract_for(source)
        self.assertEqual(contract['cases'][case], [label])
        self.assertEqual(len(contract['regressions'][label]['milestones']), 10)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, source=source)
            with patch.object(suite.subprocess, 'run', side_effect=AssertionError('must not execute artifacts')):
                proof = consumer.verify(root, candidate, HELPER, case)
                self.assertTrue(proof['requiredNativeSubsetPassed'])
                self.assertFalse(proof['wholeCasePassClaimed'])
                self.assertFalse(proof['canonicalCasePassClaimed'])
                with self.assertRaisesRegex(ValueError, 'race candidate/case contract is not reviewed'):
                    race.native_preflight(candidate, HELPER, case, root)
            summary = root / 'native-evidence/race-native-results.json'
            value = json.loads(summary.read_text())
            row = next(row for row in value['results'] if row['label'] == label)
            row['milestones'].pop()
            self.write(summary, value)
            with self.assertRaisesRegex(ValueError, 'invented or omitted'):
                consumer.verify(root, candidate, HELPER, case)

    def test_default_owner_copy_and_mpu_source_keep_complete_native_groups_separate(self):
        source = '757b751482bb970bc321e92059690a7698554358'
        candidate = {**CANDIDATE, 'source_sha': source}
        contract = suite.contract_for(source)
        self.assertEqual(len(contract['regressions']), 10)
        self.assertEqual(sum(len(v['milestones']) for v in contract['regressions'].values()), 104)
        self.assertIn('crates/ecstore/src/bucket/metadata_sys.rs', contract['sourceFiles'])
        self.assertIn('crates/ecstore/src/set_disk/mod.rs', contract['sourceFiles'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, source=source)
            with patch.object(suite.subprocess, 'run', side_effect=AssertionError('must not execute artifacts')):
                for case, label, count in [
                    ('heal.admin-nolock-safety', 'default-heal-exclusive-owner', 16),
                    ('heal.race-copy-and-metadata-update', 'copy-and-metadata-final-rename', 24),
                    ('heal.race-multipart-complete-abort', 'multipart-continue-complete-abort-final-rename', 10),
                ]:
                    with self.subTest(case=case):
                        self.assertEqual(contract['cases'][case], [label])
                        self.assertEqual(len(contract['regressions'][label]['milestones']), count)
                        proof = consumer.verify(root, candidate, HELPER, case)
                        self.assertEqual(proof['requiredRegressionLabels'], [label])
                        self.assertTrue(proof['requiredNativeSubsetPassed'])
                        self.assertFalse(proof['wholeCasePassClaimed'])
                        self.assertFalse(proof['canonicalCasePassClaimed'])
                for case in race.CASE_IDS:
                    with self.subTest(case=case):
                        if case in {'heal.race-copy-and-metadata-update', 'heal.race-multipart-complete-abort'}:
                            proof = race.native_preflight(candidate, HELPER, case, root)
                            self.assertEqual(proof['requiredRegressionLabels'], race.FULL_NATIVE_GROUPS[case])
                        else:
                            with self.assertRaisesRegex(ValueError, 'case contract is not reviewed'):
                                race.native_preflight(candidate, HELPER, case, root)

    def test_default_owner_or_copy_cannot_omit_reverse_or_invent_native_events(self):
        source = '757b751482bb970bc321e92059690a7698554358'
        candidate = {**CANDIDATE, 'source_sha': source}
        for case, label in [('heal.admin-nolock-safety', 'default-heal-exclusive-owner'),
                            ('heal.race-copy-and-metadata-update', 'copy-and-metadata-final-rename')]:
            for mutation in ('omit', 'reverse', 'invent'):
                with self.subTest(case=case, mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    self.fixture(root, source=source)
                    summary = root / 'native-evidence/race-native-results.json'
                    value = json.loads(summary.read_text())
                    row = next(row for row in value['results'] if row['label'] == label)
                    if mutation == 'omit': row['milestones'].pop()
                    elif mutation == 'reverse': row['milestones'].reverse()
                    else: row['milestones'].append(row['milestones'][0] + '-invented')
                    self.write(summary, value)
                    with self.assertRaisesRegex(ValueError, 'invented or omitted'):
                        consumer.verify(root, candidate, HELPER, case)

    def fixture(self, root, *, source=SOURCE):
        tools, evidence = root / 'native-tools', root / 'native-evidence'
        tools.mkdir()
        evidence.mkdir()
        contract = suite.contract_for(source)
        binary = tools / suite.BINARY
        binary.write_bytes(b'synthetic nonexecutable artifact; must never run')
        manifest = {'schemaVersion': 1, 'candidateCommit': source, 'artifactKind': suite.KIND,
            'candidateSourceTree': contract['sourceTree'], 'candidateCargoLockSha256': contract['cargoLockSha256'],
            'sourceFiles': contract['sourceFiles'], 'regressions': contract['regressions'], 'cases': contract['cases'],
            'buildEnvironment': suite.BUILD_ENV, 'buildCommand': suite.build_command(contract),
            'runtimeEnvironment': suite.RUNTIME_ENV, 'optimized': True, 'sourceUnmodified': True,
            'binaryName': suite.BINARY, 'binarySha256': suite.sha(binary),
            'collectorSha256': suite.sha(Path(suite.__file__)),
            'selectedContractSha256': hashlib.sha256(suite.canonical(contract)).hexdigest(),
            'canonicalCasePassClaimed': False, 'fleetExecutionClaimed': False, 'testingCommit': HELPER,
            'driverCommit': 'c' * 40, 'registrySourceSha256': suite.sha(suite.CONTRACTS),
            'runId': '123', 'runAttempt': '2'}
        if 'rustfs' in suite.packages_for(contract):
            rpc_binary = tools / suite.LIBRARIES['rustfs'][1]
            rpc_binary.write_bytes(b'distinct synthetic rustfs library test artifact')
            manifest['additionalBinaries'] = {rpc_binary.name: suite.sha(rpc_binary)}
        self.write(tools / 'race-native.json', manifest)
        rows = []
        for label, spec in contract['regressions'].items():
            output = f"running 1 test\ntest {spec['test']} ... ok\n"
            output += '\n'.join(spec['milestones']) + '\n'
            output += 'test result: ok. 1 passed; 0 failed; 0 ignored; 99 filtered out; finished in 0.1s\n'
            log = evidence / (label + '.log')
            log.write_text(output)
            rows.append({'label': label, 'test': spec['test'], 'nativeRegressionPassed': True,
                'exitCode': 0, 'runtimeEnvironment': suite.RUNTIME_ENV,
                'command': ['/synthetic/' + suite.LIBRARIES[suite.package_for(spec)][1], spec['test'], '--exact', '--show-output', '--test-threads=1'],
                'milestones': spec['milestones'], 'originalLogSha256': suite.sha(log)})
        self.write(evidence / 'race-native-results.json', {'schemaVersion': 1, 'candidateCommit': source,
            'candidateSourceTree': manifest['candidateSourceTree'], 'binarySha256': manifest['binarySha256'],
            'nativeManifestSha256': suite.sha(tools / 'race-native.json'), 'results': rows,
            'requiredNativeSubsetsComplete': True, 'canonicalCasePassClaimed': False, 'fleetExecutionClaimed': False})
        self.write(root / 'tool-run.json', {'id': 123, 'run_attempt': 2, 'status': 'completed',
            'conclusion': 'success', 'event': 'workflow_dispatch', 'repository': {'full_name': 'rustfs/rustfs'},
            'head_sha': 'c' * 40, 'path': '.github/workflows/rustfs-functional-chain.yml'})

    @staticmethod
    def write(path, value):
        path.write_text(json.dumps(value) + '\n')

    def test_loopback_candidate_runs_three_exact_tests_in_their_two_libraries(self):
        candidate = {**CANDIDATE, 'source_sha': race.LOOPBACK_CANDIDATE}
        contract = suite.contract_for(race.LOOPBACK_CANDIDATE)
        self.assertEqual(contract['cases'], {CASE: [*race.FULL_NATIVE_GROUPS[CASE], race.LOOPBACK_LABEL]})
        self.assertEqual(suite.build_command(contract), ['cargo', 'test', '--locked', '--release', '-p', 'rustfs',
                                                        '-p', 'rustfs-ecstore', '--lib', '--no-run', '--message-format=json'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, source=race.LOOPBACK_CANDIDATE)
            with patch.object(suite.subprocess, 'run', side_effect=AssertionError('admission must be read-only')):
                proof = race.native_preflight(candidate, HELPER, CASE, root)
            self.assertEqual(proof['requiredRegressionLabels'], contract['cases'][CASE])
            self.assertFalse(proof['wholeCasePassClaimed'])
            self.assertFalse(proof['fleetExecutionClaimed'])
            for other in race.CASE_IDS[1:]:
                with self.subTest(other=other), self.assertRaises(ValueError):
                    race.native_preflight(candidate, HELPER, other, root)
            tools = root / 'native-tools'
            output_by_name = {(tools / suite.LIBRARIES[suite.package_for(spec)][1], spec['test']):
                              (root / 'native-evidence' / (label + '.log')).read_text()
                              for label, spec in contract['regressions'].items()}

            def execute(args, **kwargs):
                self.assertEqual(args[2:], ['--exact', '--show-output', '--test-threads=1'])
                return subprocess.CompletedProcess(args, 0, output_by_name.pop((Path(args[0]), args[1])), '')

            with patch.object(suite.subprocess, 'run', side_effect=execute):
                suite.run(tools, root / 'run')
            self.assertFalse(output_by_name)

    def test_main_loopback_source_requires_its_own_three_test_bundle(self):
        candidate = {**CANDIDATE, 'source_sha': race.MAIN_LOOPBACK_CANDIDATE}
        previous = suite.contract_for(race.LOOPBACK_CANDIDATE)
        contract = suite.contract_for(race.MAIN_LOOPBACK_CANDIDATE)
        self.assertEqual(contract['cases'], previous['cases'])
        self.assertEqual(contract['regressions'], previous['regressions'])
        self.assertNotEqual(contract['sourceTree'], previous['sourceTree'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for source in race.LOOPBACK_CANDIDATES:
                bundle = root / source
                bundle.mkdir()
                self.fixture(bundle, source=source)
                if source == race.MAIN_LOOPBACK_CANDIDATE:
                    proof = race.native_preflight(candidate, HELPER, CASE, bundle)
                    self.assertEqual(proof['candidateSourceTree'], contract['sourceTree'])
                    self.assertEqual(proof['requiredRegressionLabels'], [*race.FULL_NATIVE_GROUPS[CASE], race.LOOPBACK_LABEL])
                    self.assertFalse(proof['wholeCasePassClaimed'])
                else:
                    with self.assertRaisesRegex(ValueError, 'native artifact changed candidate'):
                        race.native_preflight(candidate, HELPER, CASE, bundle)
            for other in race.CASE_IDS[1:]:
                with self.subTest(other=other), self.assertRaises(ValueError):
                    race.source_contract(candidate, other)

    def test_loopback_evidence_rejects_wrong_library_missing_receipt_and_source_substitution(self):
        candidate = {**CANDIDATE, 'source_sha': race.LOOPBACK_CANDIDATE}
        for mutation in ('wrong-library', 'missing-test', 'tamper-binary', 'remove-binary', 'wrong-source'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture(root, source=SOURCE if mutation == 'wrong-source' else race.LOOPBACK_CANDIDATE)
                summary = root / 'native-evidence/race-native-results.json'
                value = json.loads(summary.read_text())
                if mutation == 'wrong-library':
                    row = next(row for row in value['results'] if row['label'] == race.LOOPBACK_LABEL)
                    row['command'][0] = '/synthetic/' + suite.BINARY
                    self.write(summary, value)
                elif mutation == 'missing-test':
                    value['results'] = [row for row in value['results'] if row['label'] != race.LOOPBACK_LABEL]
                    self.write(summary, value)
                elif mutation in ('tamper-binary', 'remove-binary'):
                    binary = root / 'native-tools' / suite.LIBRARIES['rustfs'][1]
                    if mutation == 'tamper-binary':
                        binary.write_bytes(b'replaced')
                    else:
                        binary.unlink()
                with self.assertRaises(ValueError):
                    race.native_preflight(candidate, HELPER, CASE, root)

    def test_cargo_selector_requires_one_library_test_in_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            messages = target / 'cargo.jsonl'
            lib, binary = target / 'lib-test', target / 'bin-test'
            lib.touch()
            binary.touch()
            artifact = {'reason': 'compiler-artifact', 'profile': {'test': True},
                        'target': {'kind': ['lib'], 'name': 'rustfs'}, 'executable': str(lib)}
            unrelated = {**artifact, 'target': {'kind': ['bin'], 'name': 'rustfs'}, 'executable': str(binary)}
            for artifacts in ([unrelated, artifact], [unrelated], [artifact, artifact]):
                with self.subTest(artifacts=artifacts):
                    messages.write_text(''.join(json.dumps(row) + '\n' for row in artifacts))
                    if artifacts == [unrelated, artifact]:
                        self.assertEqual(suite.cargo_executable(messages, target, 'rustfs'), lib)
                    else:
                        with self.assertRaises(ValueError):
                            suite.cargo_executable(messages, target, 'rustfs')

    def test_read_only_admission_selects_only_reviewed_subset_and_never_claims_case_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            with patch.object(suite.subprocess, 'run', side_effect=AssertionError('must not execute')):
                proof = consumer.verify(root, CANDIDATE, HELPER, CASE)
            self.assertEqual(len(proof['observedRegressions']), 2)
            self.assertTrue(proof['requiredNativeSubsetPassed'])
            self.assertFalse(proof['wholeCasePassClaimed'])
            self.assertFalse(proof['canonicalCasePassClaimed'])
            self.assertFalse(proof['fleetExecutionClaimed'])

    def test_wrong_api_source_attempt_driver_helper_or_package_is_rejected(self):
        mutations = [('id', 124), ('run_attempt', 1), ('run_attempt', True), ('head_sha', 'd' * 40),
            ('status', 'in_progress'), ('conclusion', 'failure'), ('event', 'push'),
            ('path', '.github/workflows/other.yml'), ('repository', {'full_name': 'other/rustfs'})]
        for key, value in mutations:
            with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture(root)
                api = json.loads((root / 'tool-run.json').read_text())
                api[key] = value
                self.write(root / 'tool-run.json', api)
                with self.assertRaises(ValueError): consumer.verify(root, CANDIDATE, HELPER, CASE)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            for candidate, helper, case in [({**CANDIDATE, 'source_sha': 'd' * 40}, HELPER, CASE),
                ({**CANDIDATE, 'package_sha256': 'invalid'}, HELPER, CASE),
                (CANDIDATE, 'd' * 40, CASE), (CANDIDATE, HELPER, 'heal.race-version-delete')]:
                with self.subTest(candidate=candidate, helper=helper, case=case), self.assertRaises(ValueError):
                    consumer.verify(root, candidate, helper, case)

    def test_incomplete_duplicate_false_scope_wrong_command_and_log_tampering_rejected(self):
        for kind in ('missing', 'duplicate', 'case-pass', 'fleet-pass', 'scope', 'exit', 'bool-exit',
                     'command', 'test', 'environment', 'milestones', 'log', 'binary', 'manifest', 'symlink'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture(root)
                path = root / 'native-evidence/race-native-results.json'
                value = json.loads(path.read_text())
                row = value['results'][0]
                if kind == 'missing': value['results'].pop()
                elif kind == 'duplicate': value['results'][-1] = copy.deepcopy(row)
                elif kind == 'case-pass': value['canonicalCasePassClaimed'] = True
                elif kind == 'fleet-pass': value['fleetExecutionClaimed'] = True
                elif kind == 'scope': value['requiredNativeSubsetsComplete'] = False
                elif kind == 'exit': row['exitCode'] = 1
                elif kind == 'bool-exit': row['exitCode'] = False
                elif kind == 'command': row['command'].remove('--exact')
                elif kind == 'test': row['test'] = 'set_disk::other'
                elif kind == 'environment': row['runtimeEnvironment'] = {}
                elif kind == 'milestones': row['milestones'].reverse()
                elif kind == 'log': (root / 'native-evidence' / (row['label'] + '.log')).write_text('changed')
                elif kind == 'binary': (root / 'native-tools' / suite.BINARY).write_bytes(b'changed')
                elif kind == 'manifest': value['nativeManifestSha256'] = '0' * 64
                else:
                    log = root / 'native-evidence' / (row['label'] + '.log')
                    moved = log.with_suffix('.original')
                    log.rename(moved)
                    log.symlink_to(moved)
                self.write(path, value)
                with self.assertRaises(ValueError): consumer.verify(root, CANDIDATE, HELPER, CASE)

    def test_exact_output_parser_rejects_zero_multiple_ignored_and_wrong_tests(self):
        name = 'set_disk::ops::test'
        valid = f'running 1 test\ntest {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n'
        suite.exact_result(valid, name, 0)
        for output, code in [(valid, 1), (valid, False), (valid.replace('running 1 test', 'running 0 tests'), 0),
            (valid.replace('0 ignored', '1 ignored'), 0), (valid + valid, 0), (valid.replace(name, name + '_other'), 0)]:
            with self.subTest(output=output, code=code), self.assertRaises(ValueError):
                suite.exact_result(output, name, code)

    def test_ordered_events_cannot_be_missing_duplicated_reordered_or_invented(self):
        spec = suite.contract_for(SOURCE)['regressions']['committed-overwrite-cleanup']
        events = spec['milestones']
        self.assertEqual(suite.milestones('\n'.join(events), spec), events)
        for rows in [events[:-1], list(reversed(events)), events + events[:1], events + ['native_g01: invented']]:
            with self.subTest(rows=rows), self.assertRaises(ValueError): suite.milestones('\n'.join(rows), spec)

    def test_registry_additions_preserve_selected_contract_but_edits_invalidate_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            registry = json.loads(suite.CONTRACTS.read_text())
            registry['candidates']['e' * 40] = copy.deepcopy(registry['candidates'][SOURCE])
            p = root / 'registry.json'
            self.write(p, registry)
            with patch.object(suite, 'CONTRACTS', p): consumer.verify(root, CANDIDATE, HELPER, CASE)
            registry['candidates'][SOURCE]['sourceTree'] = 'f' * 40
            self.write(p, registry)
            with patch.object(suite, 'CONTRACTS', p), self.assertRaises(ValueError):
                consumer.verify(root, CANDIDATE, HELPER, CASE)

    def test_supports_unknown_and_other_case_are_distinct_from_malformed_input(self):
        for commit, case, code in [(SOURCE, CASE, 0), (SOURCE, 'heal.race-version-delete', 2),
                                  (race.LOOPBACK_CANDIDATE, CASE, 0), (race.LOOPBACK_CANDIDATE, 'heal.race-versioned-put', 2),
                                  (race.MAIN_LOOPBACK_CANDIDATE, CASE, 0), (race.MAIN_LOOPBACK_CANDIDATE, 'heal.race-versioned-put', 2),
                                  ('e' * 40, CASE, 2), ('main', CASE, 1)]:
            with self.subTest(commit=commit, case=case):
                result = subprocess.run([sys.executable, '-B', suite.__file__, 'supports', '--commit', commit,
                    '--case-id', case], capture_output=True, text=True)
                self.assertEqual(result.returncode, code, result.stderr)


if __name__ == '__main__':
    unittest.main()
