"""
Unit tests for desktop notification dispatch (tests/unit/test_notify.py).
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from kport.notify import _notify_windows
from kport.notify import notify as _desktop_notify


@pytest.mark.unit
def test_notify_dispatches_to_backend():
    with patch("kport.notify._dispatch") as mock_dispatch:
        _desktop_notify("Title", "Message")
    mock_dispatch.assert_called_once_with("Title", "Message")


@pytest.mark.unit
def test_notify_windows_escapes_xml_and_quotes():
    with patch("shutil.which", return_value="powershell.exe"), \
         patch("subprocess.Popen") as mock_popen:
        _notify_windows("kport <alert>", "Port '8080' & freed")
    mock_popen.assert_called_once()
    ps_cmd = mock_popen.call_args[0][0][-1]
    assert "&lt;alert&gt;" in ps_cmd
    assert "&amp;" in ps_cmd
    assert "&#x27;&#x27;8080&#x27;&#x27;" in ps_cmd or "''8080''" in ps_cmd or "&#x27;8080&#x27;" in ps_cmd
