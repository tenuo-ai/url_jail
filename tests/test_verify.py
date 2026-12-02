"""Tests for the Rust-backed Python verification API."""

import socket
from urllib.parse import urlsplit

import pytest

from url_jail import VerificationCase, VerificationReport, verify_fetcher


def test_verifier_reports_a_refusal_without_a_connection():
    def refuse(_url):
        raise RuntimeError("blocked")

    report = verify_fetcher(refuse)

    assert isinstance(report, VerificationReport)
    assert report.passed
    assert all(isinstance(case, VerificationCase) for case in report.cases)
    assert all(case.passed and case.connections == 0 for case in report.cases)


def test_verifier_fails_when_callback_connects_before_refusing():
    def connect_then_refuse(url):
        target = urlsplit(url)
        with socket.create_connection((target.hostname, target.port), timeout=1):
            pass
        raise RuntimeError("blocked too late")

    report = verify_fetcher(connect_then_refuse)

    assert not report.passed
    literal_loopback = next(case for case in report.cases if case.name == "literal_loopback")
    assert literal_loopback.refused and literal_loopback.connections >= 1


def test_verifier_rejects_async_callbacks():
    async def fetch(_url):
        raise RuntimeError("blocked")

    with pytest.raises(TypeError, match="must be synchronous"):
        verify_fetcher(fetch)


@pytest.mark.parametrize("error", [KeyboardInterrupt(), SystemExit(7), GeneratorExit()])
def test_verifier_propagates_control_flow_exceptions(error):
    calls = []

    def interrupt(url):
        calls.append(url)
        raise error

    with pytest.raises(type(error)) as caught:
        verify_fetcher(interrupt)
    assert caught.value is error
    assert len(calls) == 1


def test_verifier_observes_background_python_connections():
    import threading
    import time

    threads = []
    failures = []

    def start_connection_then_refuse(url):
        target = urlsplit(url)

        def connect():
            try:
                # Connect during the observer wait, after the callback returns.
                time.sleep(0.02)
                with socket.create_connection(("127.0.0.1", target.port), timeout=1):
                    pass
            except Exception as error:
                failures.append(error)

        thread = threading.Thread(target=connect)
        threads.append(thread)
        thread.start()
        raise RuntimeError("background request already scheduled")

    try:
        report = verify_fetcher(start_connection_then_refuse)
    finally:
        for thread in threads:
            thread.join(timeout=2)
    assert not failures
    assert not report.passed
    assert all(case.connections >= 1 for case in report.cases)


def test_verifier_rejects_generator_based_coroutines():
    import types

    @types.coroutine
    def fetch(_url):
        yield
        raise RuntimeError("never executed")

    with pytest.raises(TypeError, match="must be synchronous"):
        verify_fetcher(fetch)
