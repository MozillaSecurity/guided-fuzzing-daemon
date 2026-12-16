# type: ignore
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
from itertools import chain, count, repeat
from os import chdir
from pathlib import Path, PurePosixPath
from signal import SIGKILL, SIGTERM
from subprocess import TimeoutExpired
from types import SimpleNamespace

import pytest
from Collector.Collector import Collector
from FTB.ProgramConfiguration import ProgramConfiguration

from guided_fuzzing_daemon.afl import AFL_CMIN_EXCLUDED_NAMES, afl_main
from guided_fuzzing_daemon.storage import (
    CloudStorageFile,
    CloudStorageProvider,
    ResourceType,
)


class MainBreak(Exception):
    """Break out of main loop"""


def _get_path_args(arg, args):
    start = 0
    while start < len(args):
        try:
            loc = args.index(arg, start)
        except ValueError:
            break
        yield Path(args[loc + 1])
        start = loc + 2


def _instance_no(popen_args):
    if "-M" in popen_args[0]:
        return int(popen_args[0][popen_args[0].index("-M") + 1])
    return int(popen_args[0][popen_args[0].index("-S") + 1])


@pytest.fixture(name="afl")
def afl_common(mocker, tmp_path):
    """afl unittest boilerplate"""

    def storage_file_factory(path):
        file_type = mocker.Mock(spec=CloudStorageFile)
        file_type.return_value.path = PurePosixPath(path)
        return file_type()

    def iter_impl(prefix):
        if "/queues/" in str(prefix):
            yield storage_file_factory("project/queues/test.bin")
        else:
            yield storage_file_factory("project/corpus/test.bin")

    class _result:
        aflbindir = tmp_path / "aflbindir"
        args = mocker.Mock()
        autorunner = mocker.patch("guided_fuzzing_daemon.afl.AutoRunner", autospec=True)
        cfg = mocker.patch(
            "guided_fuzzing_daemon.afl.ProgramConfiguration", autospec=True
        )
        collector = mocker.Mock(spec=Collector)
        corpus_in = tmp_path / "corpus"
        corpus_out = tmp_path / "corpus.out"
        popen = mocker.patch("guided_fuzzing_daemon.afl.Popen", autospec=True)
        s3m = mocker.Mock(spec=CloudStorageProvider)
        s3m.iter.side_effect = iter_impl
        # set `side_effect=chain(repeat(None, <n>), [MainBreak])` to control how many
        # times the main loop will iterate before breaking
        sleep = mocker.patch(
            "guided_fuzzing_daemon.afl.sleep",
            autospec=True,
            side_effect=[MainBreak, None],
        )
        # time() increasing by 1.0s every call
        time = mocker.patch(
            "guided_fuzzing_daemon.afl.time", autospec=True, side_effect=count(1.0, 1.0)
        )
        warn_local = mocker.patch("guided_fuzzing_daemon.afl.warn_local", autospec=True)

        def __init__(self):
            def is_terminated():
                if (
                    self.popen.return_value.terminate.call_count
                    or self.popen.return_value.kill.call_count
                ):
                    return 2
                return None

            self.popen.return_value.poll.side_effect = is_terminated
            self.popen.return_value.wait.return_value = 2

            def popen_touch_fuzzer_stats(*args, **_kwds):
                idx = str(_instance_no(args))
                (self.corpus_out / idx).mkdir(exist_ok=True)
                (self.corpus_out / idx / "crashes").mkdir(exist_ok=True)
                (self.corpus_out / idx / "fuzzer_stats").write_text(
                    "execs_done : 123\n"
                )
                (self.corpus_out / idx / "queue").mkdir(exist_ok=True)
                (self.corpus_out / idx / "queue" / "id_000000,orig:seed").write_bytes(
                    b"seed"
                )
                return mocker.DEFAULT

            self.popen.side_effect = popen_touch_fuzzer_stats
            (tmp_path / "firefox").mkdir(parents=True)
            binary = tmp_path / "firefox" / "firefox"
            binary.touch()
            self.aflbindir.mkdir()
            self.corpus_in.mkdir()
            (self.corpus_in / "test1.bin").write_text("A")
            (self.corpus_in / "test2.bin").write_text("B")

            self.args.afl_add_corpus = []
            self.args.afl_async_corpus = False
            self.args.afl_hide_logs = False
            self.args.afl_log_pattern = None
            self.args.afl_log_pattern = None
            self.args.aflbindir = self.aflbindir
            self.args.bucket = "bucket"
            self.args.corpus_in = self.corpus_in
            self.args.corpus_out = self.corpus_out
            self.args.corpus_refresh = False
            self.args.env = None
            self.args.env_percent = None
            self.args.instances = 1
            self.args.max_runtime = float("inf")
            self.args.metadata = []
            self.args.project = "project"
            self.args.provider = "test"
            self.args.queue_upload = False
            self.args.rargs = [str(tmp_path / "firefox" / "firefox")]
            self.args.stats = None

        def ret_main(self):
            chdir(tmp_path)
            return afl_main(self.args, self.collector, self.s3m)

        def main(self):
            chdir(tmp_path)
            with pytest.raises(MainBreak):
                return afl_main(self.args, self.collector, self.s3m)

    yield _result()


def test_afl_01(afl, mocker, tmp_path):
    """afl processes startup"""
    # setup
    mocker.patch("os.environ", {"genv1": "gval1"})
    afl.sleep.side_effect = chain(repeat(None, 124), [MainBreak, None])
    afl.args.instances = 2
    afl.args.env = {"env1": "val1", "env2": "val2"}
    afl.args.metadata.extend(("meta1=metaval1", "meta2=metaval2"))
    stats = mocker.patch("guided_fuzzing_daemon.afl.AFLStats", autospec=True)

    # test
    afl.main()

    # check
    assert stats.return_value.update_and_write.call_count == 0
    assert afl.popen.call_count == 2
    cfg_inst = afl.cfg.fromBinary.return_value
    assert cfg_inst.addEnvironmentVariables.call_args_list == [
        mocker.call({"env1": "val1", "env2": "val2"})
    ]
    assert cfg_inst.addMetadata.call_args_list == [
        mocker.call({"meta1": "metaval1", "meta2": "metaval2"})
    ]
    assert afl.popen.call_args.kwargs["env"] == {
        "AFL_NO_CRASH_README": "1",
        "AFL_NO_UI": "1",
        "LD_LIBRARY_PATH": f"{tmp_path / 'firefox' / 'gtest'}:{tmp_path / 'firefox'}",
        "genv1": "gval1",
        "env1": "val1",
        "env2": "val2",
    }
    # check that terminate is called, not kill
    popen = afl.popen.return_value
    assert popen.terminate.call_count == 2
    assert popen.poll.call_count > 0
    assert popen.kill.call_count == 0
    assert popen.wait.call_count == 0


def test_afl_02(afl, mocker):
    """afl queue is uploaded"""
    # setup
    mocker.patch("guided_fuzzing_daemon.afl.QUEUE_UPLOAD_PERIOD", 90)
    afl.sleep.side_effect = chain(repeat(None, 60), [MainBreak, None])
    afl.args.queue_upload = True
    syncer = mocker.patch("guided_fuzzing_daemon.afl.CorpusSyncer", autospec=True)
    syncer.return_value.extra_queues = []

    # test
    afl.main()

    # check that upload is called once in the loop, once in finally
    assert syncer.call_count == 1
    assert syncer.call_args[0][1].path == afl.corpus_out / "0" / "queue"
    assert syncer.return_value.upload_queue.call_count == 2


def test_afl_03a(afl):
    """afl subprocess are terminated then killed"""
    afl.sleep.side_effect = chain(repeat(None, 64), [MainBreak], repeat(None))

    def is_killed():
        if afl.popen.return_value.kill.call_count:
            return 2
        return None

    afl.popen.return_value.poll.side_effect = is_killed

    # test
    afl.main()

    # check that terminate is called, then kill
    popen = afl.popen.return_value
    assert popen.terminate.call_count == 1
    assert popen.poll.call_count > 0
    assert popen.kill.call_count == 1
    assert popen.wait.call_count == 1


def test_afl_03b(afl, caplog):
    """afl subprocess are terminated then killed but kill is ignored"""
    afl.sleep.side_effect = chain(repeat(None, 64), [MainBreak], repeat(None))

    afl.popen.return_value.pid = 123
    afl.popen.return_value.poll.side_effect = repeat(None)
    afl.popen.return_value.wait.side_effect = TimeoutExpired([], 1)

    # test
    afl.main()

    # check that terminate is called, then kill
    popen = afl.popen.return_value
    assert popen.terminate.call_count == 1
    assert popen.poll.call_count > 0
    assert popen.kill.call_count == 1
    assert popen.wait.call_count == 1
    assert any(
        "123 did not exit after SIGKILL" in record.message for record in caplog.records
    )


@pytest.mark.parametrize(
    "dupe, have_collector, autorun_repro",
    [
        pytest.param(False, False, True, id="no-collector"),
        pytest.param(True, True, True, id="dupe"),
        pytest.param(False, True, True, id="report"),
        pytest.param(False, False, False, id="no-repro-no-collector"),
        pytest.param(False, True, False, id="no-repro-report"),
    ],
)
def test_afl_04(afl, autorun_repro, dupe, have_collector, tmp_path):
    """afl crashes are re-run using AutoRunner and reported"""
    # setup
    afl.sleep.side_effect = chain(repeat(None, 32), [MainBreak, None])
    runner = afl.autorunner.fromBinaryArgs.return_value
    crash_info = runner.getCrashInfo.return_value
    crash_info.stdout = "blah\n"
    crash_info.stderr = "error\n"
    runner.run.return_value = autorun_repro
    orig_popen_cb = afl.popen.side_effect

    def popen_create_crash(*args, **kwds):
        result = orig_popen_cb(*args, **kwds)
        (afl.corpus_out / "0" / "crashes" / "crash").touch()
        return result

    afl.popen.side_effect = popen_create_crash
    if have_collector:
        if dupe:
            (tmp_path / "sig").touch()
            afl.collector.search.return_value = (tmp_path / "sig", {})
        else:
            afl.collector.search.return_value = (None, None)
            afl.collector.submit.return_value = {
                "id": 1234,
                "shortSignature": "SecurityError: this looks bad",
            }
    else:
        assert not dupe
        afl.collector = None

    # test
    afl.main()

    # check
    if have_collector:
        assert not (afl.corpus_out / "0" / "crashes" / "crash").exists()
        assert runner.run.call_count == 1
        if not autorun_repro:
            assert afl.collector.submit.call_count == 0
            assert (afl.corpus_out / "0" / "crashes" / "crash.norepro").exists()
        else:
            assert (afl.corpus_out / "0" / "crashes" / "crash.processed").exists()
            if dupe:
                assert afl.collector.submit.call_count == 0
            else:
                assert afl.collector.submit.call_count == 1
    else:
        assert runner.run.call_count == 0
        assert not (afl.corpus_out / "0" / "crashes" / "crash.processed").is_file()


def test_afl_05(afl, mocker, tmp_path):
    """afl async corpus mode"""
    # setup
    mocker.patch("os.environ", {})
    afl.sleep.side_effect = chain(repeat(None, 124), [MainBreak, None])
    afl.args.afl_async_corpus = True
    afl.args.instances = 2
    orig_popen_cb = afl.popen.side_effect

    def popen_check_corpus(*args, **kwds):
        result = orig_popen_cb(*args, **kwds)
        corpus = Path(args[0][args[0].index("-i") + 1])
        assert corpus != afl.corpus_in
        assert len(list(corpus.iterdir())) == 1
        assert next(corpus.iterdir()).read_text() in {"A", "B"}
        return result

    afl.popen.side_effect = popen_check_corpus

    # test
    afl.main()

    # check
    popen_calls = afl.popen.call_args_list
    assert len(popen_calls) == 2
    main, sec = popen_calls
    assert main.kwargs["env"] == {
        "AFL_FINAL_SYNC": "1",
        "AFL_IMPORT_FIRST": "1",
        "AFL_NO_CRASH_README": "1",
        "AFL_NO_UI": "1",
        "LD_LIBRARY_PATH": f"{tmp_path / 'firefox' / 'gtest'}:{tmp_path / 'firefox'}",
    }
    assert sec.kwargs["env"] == {
        "AFL_NO_CRASH_README": "1",
        "AFL_NO_UI": "1",
        "LD_LIBRARY_PATH": f"{tmp_path / 'firefox' / 'gtest'}:{tmp_path / 'firefox'}",
    }
    assert (
        main.args[0][main.args[0].index("-i") + 1]
        == sec.args[0][sec.args[0].index("-i") + 1]
    )
    assert set(_get_path_args("-F", main.args[0])) == {afl.corpus_in}
    assert afl.corpus_in not in set(_get_path_args("-F", sec.args[0]))


@pytest.mark.parametrize("all_seeds_fail", [False, True])
@pytest.mark.parametrize("partial_queue", [False, True])
def test_afl_async_corpus_retries_failed_startup(
    afl, mocker, all_seeds_fail, partial_queue
):
    afl.args.afl_async_corpus = True
    afl.args.afl_hide_logs = True
    afl.args.instances = 2
    afl.args.max_runtime = 200
    afl.sleep.side_effect = repeat(None)
    start_instance = afl.popen.side_effect
    failed_process = mocker.Mock()
    failed_process.poll.return_value = failed_process.wait.return_value = -9
    launches = []

    def start_with_seed(*args, **kwds):
        instance = _instance_no(args)
        seed_dir = next(_get_path_args("-i", args[0]))
        (seed,) = seed_dir.iterdir()
        launches.append((instance, seed.name))
        if len(launches) == 1 or all_seeds_fail:
            assert instance == 0
            if len(launches) == 1 and partial_queue:
                queue = afl.corpus_out / "0" / "queue"
                queue.mkdir(parents=True)
                (queue / "id_000001,src:000000").write_bytes(b"partial")
            return failed_process
        return start_instance(*args, **kwds)

    afl.popen.side_effect = start_with_seed

    assert afl.ret_main() == int(all_seeds_fail)
    assert {seed for _, seed in launches[:2]} == {"test1.bin", "test2.bin"}
    assert [instance for instance, _ in launches[:2]] == [0, 0]
    if all_seeds_fail:
        assert len(launches) == 2
    else:
        assert launches[2:] == [(1, launches[1][1])]
    assert {path.name for path in afl.corpus_in.iterdir()} == {"test1.bin", "test2.bin"}


def test_afl_06(afl, mocker, tmp_path):
    """afl stats are written"""
    # setup
    stats = mocker.patch("guided_fuzzing_daemon.afl.AFLStats", autospec=True)
    afl.sleep.side_effect = chain(repeat(None, 100), [MainBreak, None])
    afl.args.stats = tmp_path / "stats"

    # test
    afl.main()

    # stats should be written a few times in 100 loops
    assert stats.return_value.update_and_write.call_count > 3
    assert stats.return_value.update_and_write.call_args == mocker.call(
        tmp_path / "stats", [afl.corpus_out / "0"]
    )


def test_afl_07(afl):
    """afl exited processes are restarted"""
    # setup
    afl.sleep.side_effect = chain(repeat(None, 200), [MainBreak, None])
    is_terminated = afl.popen.return_value.poll.side_effect

    def is_terminated_iter():
        while True:
            yield is_terminated()

    afl.popen.return_value.poll.side_effect = chain(
        repeat(None, 30), [1], is_terminated_iter()
    )

    # test
    afl.main()

    # exited process should have been restarted once
    assert afl.popen.call_count == 2
    assert (
        afl.popen.call_args_list[1].args[0][
            afl.popen.call_args_list[1].args[0].index("-i") + 1
        ]
        == "-"
    )
    assert afl.popen.return_value.terminate.call_count == 1


@pytest.mark.parametrize("killed_instance", [0, 1])
def test_afl_instances_resume_independently(afl, killed_instance):
    afl.args.instances = 2
    afl.args.max_fuzz_runs = 50
    launches = []
    children = []

    class Child:
        def __init__(self, instance, ordinal):
            self.instance = instance
            self.ordinal = ordinal
            self.terminated = False

        def poll(self):
            both_started = all(
                any(instance == idx for instance, _ in launches) for idx in (0, 1)
            )
            if both_started and self.instance == killed_instance and self.ordinal <= 2:
                return -9
            return 0 if self.terminated else None

        def wait(self, **_kwargs):
            return -9

        def terminate(self):
            self.terminated = True

        def kill(self):
            self.terminated = True

    def start(*args, **_kwargs):
        instance = _instance_no(args)
        ordinal = sum(inst == instance for inst, _ in launches) + 1
        if ordinal > 1:
            peer_children = [child for child in children if child.instance != instance]
            assert peer_children
            assert not peer_children[0].terminated
        launches.append((instance, args[0]))
        output = afl.corpus_out / str(instance)
        output.mkdir(exist_ok=True)
        (output / "queue").mkdir(exist_ok=True)
        (output / "queue" / f"id_{ordinal:06d}").write_bytes(b"saved")
        (output / "fuzzer_stats").write_text(f"execs_done : {100 + ordinal}\n")
        child = Child(instance, ordinal)
        children.append(child)
        return child

    afl.popen.side_effect = start

    def stop_after_expected_launches(_delay):
        if len(launches) >= 4:
            afl.args.max_runtime = 0

    afl.sleep.side_effect = stop_after_expected_launches
    assert afl.ret_main() == 0

    assert [instance for instance, _ in launches].count(killed_instance) == 3
    assert [instance for instance, _ in launches].count(1 - killed_instance) == 1
    launch_counts = {0: 0, 1: 0}
    for instance, args in launches:
        launch_counts[instance] += 1
        input_arg = args[args.index("-i") + 1]
        if launch_counts[instance] > 1:
            assert input_arg == "-"
        else:
            assert input_arg == str(afl.corpus_in.resolve())
        assert args[args.index("-E") + 1] == (
            "50" if launch_counts[instance] == 1 else str(149 + launch_counts[instance])
        )
    resumed = [args for instance, args in launches if instance == killed_instance][1:]
    assert [args[args.index("-E") + 1] for args in resumed] == ["151", "152"]
    assert sum(child.instance == 1 - killed_instance for child in children) == 1


@pytest.mark.parametrize("stats_state", ["stale", "missing"])
def test_afl_failed_resume_preserves_output(afl, mocker, caplog, stats_state):
    afl.args.afl_async_corpus = True
    original_start = afl.popen.side_effect
    starts = 0
    failed = mocker.Mock()
    failed.poll.return_value = failed.wait.return_value = -9

    def start(*args, **kwargs):
        nonlocal starts
        starts += 1
        if starts == 1:
            return original_start(*args, **kwargs)
        if stats_state == "missing":
            (afl.corpus_out / "0" / "fuzzer_stats").unlink()
        return failed

    afl.popen.side_effect = start
    afl.popen.return_value.poll.side_effect = [-9]
    afl.sleep.side_effect = repeat(None)

    assert afl.ret_main() == 1
    assert afl.popen.call_count == 2
    assert (
        afl.popen.call_args_list[1].args[0][
            afl.popen.call_args_list[1].args[0].index("-i") + 1
        ]
        == "-"
    )
    assert "resume failed" in caplog.text
    assert "status -9" in caplog.text
    assert (afl.corpus_out / "0" / "queue" / "id_000000,orig:seed").exists()


def test_afl_resume_rejects_unusable_nonempty_staging(afl, caplog):
    def fail_with_staging():
        resume = afl.corpus_out / "0" / "_resume"
        resume.mkdir(parents=True)
        (resume / "README.txt").write_text("metadata")
        return 1

    afl.popen.return_value.poll.side_effect = fail_with_staging
    afl.sleep.side_effect = repeat(None)

    assert afl.ret_main() == 1
    assert "no usable queue" in caplog.text
    assert (afl.corpus_out / "0" / "queue" / "id_000000,orig:seed").exists()
    assert (afl.corpus_out / "0" / "_resume" / "README.txt").exists()


@pytest.mark.parametrize(
    "instances, hide, pattern",
    [
        pytest.param(1, False, "%d", id="instance-pattern"),
        pytest.param(1, False, "", id="instance-plain"),
        pytest.param(2, False, "%d", id="two-instances"),
        pytest.param(1, True, "", id="hide-logs"),
    ],
)
def test_afl_08(afl, capsys, hide, instances, pattern, tmp_path):
    """test that logs are teed"""
    # setup
    afl.sleep.side_effect = chain(repeat(None, 124), [MainBreak, None])
    afl.args.afl_hide_logs = hide
    afl.args.afl_log_pattern = str(tmp_path / f"afl{pattern}")
    afl.args.instances = instances

    out = []
    out_line = [None] * instances
    ctrs = [count(1) for _ in range(instances)]
    orig_sleep_iter = afl.sleep.side_effect

    def sleep_write_logs(*args, **_kwds):
        # write to log files whenever sleep() is called in the afl_main loop
        for args, _kwds in afl.popen.call_args_list:
            idx = _instance_no(args)
            filename = afl.args.afl_log_pattern
            if pattern:
                filename = filename % (idx,)
            value = next(ctrs[idx])
            cont = bool(value % 2)
            with open(filename, "a", encoding="utf-8") as hnd:
                print(value, end="" if cont else "\n", file=hnd)
            # save the values as printed to log files, so we can compare to stdout
            if not hide:
                if out_line[idx] is None:
                    out_line[idx] = len(out)
                    out.append(f"[{idx}] {value}")
                else:
                    out[out_line[idx]] = f"{out[out_line[idx]]}{value}"
                if not cont:
                    out_line[idx] = None
        # handle default sleep() side-effects
        result = next(orig_sleep_iter)
        if isinstance(result, type) and issubclass(result, Exception):
            raise result()
        return result

    afl.sleep.side_effect = sleep_write_logs

    # test
    afl.main()

    # logs should have been written to stdout
    stdio = capsys.readouterr()
    assert stdio.out.splitlines() == out


def test_afl_09(afl, tmp_path):
    """afl max runtime"""
    # setup
    afl.args.max_runtime = 30.0
    afl.sleep.side_effect = chain(repeat(None, 60), [MainBreak, None])

    # test
    chdir(tmp_path)
    result = afl_main(afl.args, afl.collector, afl.s3m)

    assert result == 0


def test_afl_10(afl, mocker):
    """afl multiple instances use different env vars and configurations"""
    # setup
    cfg1 = mocker.Mock(spec=ProgramConfiguration)
    cfg2 = mocker.Mock(spec=ProgramConfiguration)
    mocker.patch(
        "guided_fuzzing_daemon.afl.create_envs",
        return_value=(
            ({"env1": "val1", "env2": "val2"}, {"env3": "val3", "env4": "val4"}),
            (cfg1, cfg2),
        ),
    )
    afl.sleep.side_effect = chain(repeat(None, 64), [MainBreak, None])
    runner = afl.autorunner.fromBinaryArgs.return_value
    afl.args.instances = 2
    orig_popen_cb = afl.popen.side_effect

    def popen_create_crash(*args, **kwds):
        result = orig_popen_cb(*args, **kwds)
        idx = _instance_no(args)
        (afl.corpus_out / str(idx) / "crashes" / "crash").touch()
        return result

    afl.popen.side_effect = popen_create_crash
    afl.collector.search.return_value = (None, None)
    afl.collector.submit.return_value = {
        "id": 1234,
        "shortSignature": "SecurityError: this looks bad",
    }

    # test
    afl.main()

    # check
    assert afl.popen.call_count == 2
    assert afl.popen.call_args_list[0][1]["env"] == {
        "AFL_FINAL_SYNC": "1",
        "env1": "val1",
        "env2": "val2",
    }
    assert afl.popen.call_args_list[1][1]["env"] == {
        "env3": "val3",
        "env4": "val4",
    }
    assert runner.getCrashInfo.call_count == 2


def test_afl_11(afl, mocker, tmp_path):
    """afl additional corpus"""
    # setup
    mocker.patch("os.environ", {})
    afl.sleep.side_effect = chain(repeat(None, 124), [MainBreak, None])
    corpus_add = tmp_path / "corpus.add"
    afl.args.afl_add_corpus.append(corpus_add)
    afl.args.instances = 2

    # test
    afl.main()

    # check
    popen_calls = afl.popen.call_args_list
    assert len(popen_calls) == 2
    main, sec = popen_calls
    assert set(_get_path_args("-F", main.args[0])) == {corpus_add}
    assert set(_get_path_args("-F", sec.args[0])) == set()


def test_afl_12(afl, tmp_path):
    """afl max memory"""
    # setup
    afl.args.memory_limit = 10
    afl.sleep.side_effect = chain(repeat(None, 60), [MainBreak, None])

    # test
    chdir(tmp_path)
    with pytest.raises(MainBreak):
        afl_main(afl.args, afl.collector, afl.s3m)

    popen_calls = afl.popen.call_args_list
    assert len(popen_calls) == 1
    assert popen_calls[0].args[0][popen_calls[0].args[0].index("-m") + 1] == "10"


def test_afl_13(afl, mocker, tmp_path):
    """afl debug is handled"""
    # setup
    afl.sleep.side_effect = chain(repeat(None, 1000), [MainBreak, None])
    afl.args.afl_log_pattern = str(tmp_path / "afl%d")
    afl.args.instances = 2
    cfg1 = mocker.Mock(spec=ProgramConfiguration)
    cfg2 = mocker.Mock(spec=ProgramConfiguration)
    mocker.patch(
        "guided_fuzzing_daemon.afl.create_envs",
        return_value=(
            ({}, {}),
            (cfg1, cfg2),
        ),
    )

    debug_printed = False

    def is_terminated():
        if debug_printed:
            return 1
        return None

    afl.popen.return_value.poll.side_effect = is_terminated
    orig_sleep_iter = afl.sleep.side_effect

    def sleep_write_logs(*args, **_kwds):
        nonlocal debug_printed
        # write to log files whenever sleep() is called in the afl_main loop
        for args, _kwds in afl.popen.call_args_list:
            idx = _instance_no(args)
            filename = afl.args.afl_log_pattern % (idx,)
            if idx == 1 and not debug_printed:
                with open(filename, "a", encoding="utf-8") as hnd:
                    print("Run again with AFL_DEBUG=1", file=hnd)
                    debug_printed = True
        # handle default sleep() side-effects
        result = next(orig_sleep_iter)
        if isinstance(result, type) and issubclass(result, Exception):
            raise result()
        return result

    afl.sleep.side_effect = sleep_write_logs

    # test
    # afl.main()
    assert afl.ret_main() == 1

    # exited process should have been restarted once
    assert afl.popen.call_count == 3
    assert afl.popen.call_args_list[0][1]["env"] == {
        "AFL_FINAL_SYNC": "1",
    }
    assert afl.popen.call_args_list[1][1]["env"] == {}
    assert afl.popen.call_args_list[2][1]["env"] == {
        "AFL_FINAL_SYNC": "1",
        "AFL_DEBUG": "1",
    }


@pytest.mark.parametrize("max_fuzz_time", (None, 10))
def test_afl_14(afl, max_fuzz_time, tmp_path):
    """afl max fuzz time"""
    # setup
    afl.args.max_fuzz_time = max_fuzz_time
    afl.sleep.side_effect = chain(repeat(None, 60), [MainBreak, None])

    # test
    chdir(tmp_path)
    with pytest.raises(MainBreak):
        afl_main(afl.args, afl.collector, afl.s3m)

    popen_calls = afl.popen.call_args_list
    assert len(popen_calls) == 1
    if max_fuzz_time:
        assert popen_calls[0].args[0][popen_calls[0].args[0].index("-V") + 1] == str(
            max_fuzz_time
        )
    else:
        with pytest.raises(ValueError):
            popen_calls[0].args[0].index("-V")


@pytest.mark.parametrize("max_fuzz_runs", (None, 10))
def test_afl_15(afl, max_fuzz_runs, tmp_path):
    """afl max fuzz runs"""
    # setup
    afl.args.max_fuzz_runs = max_fuzz_runs
    afl.sleep.side_effect = chain(repeat(None, 60), [MainBreak, None])

    # test
    chdir(tmp_path)
    with pytest.raises(MainBreak):
        afl_main(afl.args, afl.collector, afl.s3m)

    popen_calls = afl.popen.call_args_list
    assert len(popen_calls) == 1
    if max_fuzz_runs:
        assert popen_calls[0].args[0][popen_calls[0].args[0].index("-E") + 1] == str(
            max_fuzz_runs
        )
    else:
        with pytest.raises(ValueError):
            popen_calls[0].args[0].index("-E")


def test_afl_refresh_01(afl, mocker, tmp_path):
    """AFL corpus refresh cmin"""
    # setup
    mocker.patch("guided_fuzzing_daemon.storage.StatAggregator", autospec=True)
    mocker.patch("guided_fuzzing_daemon.storage.CorpusSyncer", autospec=True)
    afl.args.corpus_refresh = tmp_path / "refresh"

    # should fail without afl-cmin
    assert afl.ret_main() == 2


@pytest.mark.parametrize("empty_queue", [False, True])
def test_afl_refresh_02(afl, mocker, tmp_path, empty_queue):
    """AFL corpus refresh"""
    # setup
    refresh_path = tmp_path / "refresh"
    stats = mocker.patch("guided_fuzzing_daemon.storage.StatAggregator", autospec=True)
    syncer = mocker.patch("guided_fuzzing_daemon.storage.CorpusSyncer", autospec=True)
    syncer.return_value.corpus = SimpleNamespace(path=refresh_path)
    mocker.patch("os.environ", {"LD_LIBRARY_PATH": "/test/lib"})
    afl.args.corpus_refresh = refresh_path
    (afl.aflbindir / "afl-cmin").touch()

    # Mock download_resource to create test files in both directories
    def download_resource(resource_type, dest_path, **_kwargs):
        if resource_type == ResourceType.CORPUS:
            (dest_path / "test1").write_text("test")
        elif resource_type == ResourceType.QUEUE:
            (dest_path / "test2").write_text("" if empty_queue else "test")
        return mocker.DEFAULT

    syncer.return_value.download_resource.side_effect = download_resource

    def fake_run(*_args, **kwds):
        assert "env" in kwds
        assert "LD_LIBRARY_PATH" in kwds["env"]
        ld_lib_path = tuple(Path(p) for p in kwds["env"]["LD_LIBRARY_PATH"].split(":"))
        assert {binary.parent / "gtest", binary.parent, Path("/test/lib")} <= set(
            ld_lib_path
        )
        assert ld_lib_path.index(binary.parent / "gtest") < ld_lib_path.index(
            binary.parent
        )
        assert ld_lib_path.index(binary.parent) < ld_lib_path.index(Path("/test/lib"))

        updated_tests_dir = refresh_path / "tests" / ".traces"
        updated_tests_dir.mkdir(parents=True, exist_ok=True)
        (updated_tests_dir / "min1.bin").write_text("minimized_test")

        return mocker.DEFAULT

    binary = tmp_path / "firefox" / "firefox"
    afl.args.stats = tmp_path / "stats"
    afl.popen.side_effect = fake_run
    afl.popen.return_value.poll.side_effect = chain(
        repeat(None, 35), [0], repeat(None, 35), [0]
    )
    afl.sleep.side_effect = repeat(None)
    afl.popen.return_value.wait.return_value = 0

    # test
    result = afl.ret_main()

    # check
    assert result == 0
    assert syncer.return_value.method_calls == [
        mocker.call.download_resource(
            ResourceType.CORPUS,
            mocker.ANY,
            seen_hashes=set(),
            preserve_names=frozenset(),
            exclude_names=AFL_CMIN_EXCLUDED_NAMES,
        ),
        mocker.call.download_resource(
            ResourceType.QUEUE,
            mocker.ANY,
            seen_hashes=set(),
            skipped_hashes=set(),
            preserve_names=frozenset(),
            exclude_names=AFL_CMIN_EXCLUDED_NAMES,
        ),
        mocker.call.upload_corpus(),
        mocker.call.delete_queues(),
    ]
    assert afl.popen.call_count == (2 if empty_queue else 3)
    assert stats.return_value.write_file.call_count == (2 if empty_queue else 3)


def test_afl_refresh_keyboard_interrupt_corpus_collection(afl, mocker, tmp_path):
    """AFL corpus refresh KeyboardInterrupt during corpus trace collection"""
    refresh_path = tmp_path / "refresh"
    syncer = mocker.patch("guided_fuzzing_daemon.storage.CorpusSyncer", autospec=True)
    syncer.return_value.corpus = SimpleNamespace(path=refresh_path)
    afl.args.corpus_refresh = refresh_path
    (afl.aflbindir / "afl-cmin.awk").touch()

    def download_resource(resource_type, dest_path, **_kwargs):
        if resource_type == ResourceType.CORPUS:
            (dest_path / "test1").write_text("test")
        elif resource_type == ResourceType.QUEUE:
            (dest_path / "test2").write_text("test")
        return mocker.DEFAULT

    syncer.return_value.download_resource.side_effect = download_resource
    afl.popen.side_effect = None
    collector = afl.popen.return_value
    collector.pid = 12345
    collector.poll.side_effect = KeyboardInterrupt()
    collector.wait.side_effect = [
        TimeoutExpired("afl-cmin", 2),
        TimeoutExpired("afl-cmin", 5),
        -SIGKILL,
    ]
    killpg = mocker.patch("guided_fuzzing_daemon.afl.os.killpg")

    with pytest.raises(KeyboardInterrupt):
        afl.ret_main()

    # Verify that afl-cmin was never run on queues
    assert afl.popen.call_count == 1
    assert killpg.call_args_list == [
        mocker.call(collector.pid, SIGTERM),
        mocker.call(collector.pid, SIGKILL),
    ]
    assert collector.wait.call_args_list == [
        mocker.call(timeout=2),
        mocker.call(timeout=5),
        mocker.call(),
    ]

    # Verify upload corpus was never called
    assert syncer.return_value.upload_corpus.call_count == 0


def test_afl_refresh_keyboard_interrupt_queue_collection(afl, mocker, tmp_path):
    """AFL corpus refresh KeyboardInterrupt during queue trace collection"""
    refresh_path = tmp_path / "refresh"
    syncer = mocker.patch("guided_fuzzing_daemon.storage.CorpusSyncer", autospec=True)
    syncer.return_value.corpus = SimpleNamespace(path=refresh_path)
    afl.args.corpus_refresh = refresh_path
    (afl.aflbindir / "afl-cmin").touch()

    def fake_run(*_args, **_kwargs):
        if afl.popen.call_count == 1:
            # After first call (corpus processing), create output files
            updated_tests_dir = refresh_path / "tests"
            trace_dir = updated_tests_dir / ".traces"
            trace_dir.mkdir(parents=True, exist_ok=True)
            (updated_tests_dir / "test.bin").write_text("testcase")
            (trace_dir / "test.bin").write_text("12345")
        elif afl.popen.call_count == 2:  # Second call (second iteration)
            raise KeyboardInterrupt()
        return mocker.DEFAULT

    def download_resource(target: ResourceType, dest_path, **_kwargs):
        if target == ResourceType.CORPUS:
            (dest_path / "test1").write_text("test")
        if target == ResourceType.QUEUE:
            (dest_path / "test2").write_text("test")
        return mocker.DEFAULT

    syncer.return_value.download_resource.side_effect = download_resource
    afl.popen.side_effect = fake_run

    # Override sleep to not raise MainBreak for this test
    afl.sleep.side_effect = repeat(None)

    mock_proc = afl.popen.return_value

    # Corpus trace: poll once then return None
    # Queue trace: raise KeyboardInterrupt during poll
    mock_proc.poll.side_effect = [None, 0, KeyboardInterrupt()]
    mock_proc.wait.return_value = 0

    with pytest.raises(KeyboardInterrupt):
        afl.ret_main()

    # Verify that process_proc was started after the interrupt
    assert afl.popen.call_count == 3
    assert mock_proc.wait.call_count >= 1

    # Verify upload corpus was called
    assert syncer.return_value.upload_corpus.call_count == 1

    call_args_list = afl.popen.call_args_list

    # Corpus trace collection
    first_call_args = call_args_list[0][0][0]
    assert str(afl.aflbindir / "afl-cmin") == first_call_args[0]
    assert "-i" in first_call_args
    assert "-c" in first_call_args

    # Queue trace collection
    second_call_args = call_args_list[1][0][0]
    assert str(afl.aflbindir / "afl-cmin") == second_call_args[0]
    assert "-i" in second_call_args
    assert "-c" in second_call_args

    # Process traces
    third_call_args = call_args_list[2][0][0]
    assert str(afl.aflbindir / "afl-cmin") == third_call_args[0]
    assert "-p" in third_call_args
