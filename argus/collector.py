"""Read-only collection from the Windows Sysmon Operational event channel."""

from typing import Any

from argus.event_parser import parse_sysmon_xml

try:
    import win32evtlog
except ImportError:  # pragma: no cover - exercised only when pywin32 is absent
    win32evtlog = None

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

_EVENT_TYPES = {
    1: "process_create",
    3: "network_connection",
    10: "process_access",
    11: "file_create",
}
_status_message = ""


def get_collector_status() -> str:
    """Return the most recent collector status message."""

    return _status_message


def safe_evt_close(handle: object | None) -> None:
    """Close an event handle when the installed pywin32 version supports it."""

    if handle is None or win32evtlog is None:
        return
    close = getattr(win32evtlog, "EvtClose", None)
    if close is not None:
        close(handle)


def check_sysmon_channel() -> bool:
    """Return whether the Sysmon Operational channel can be queried."""

    global _status_message

    if win32evtlog is None:
        _status_message = "pywin32 is unavailable; the Sysmon channel cannot be queried."
        return False

    query_handle = None
    try:
        query_handle = win32evtlog.EvtQuery(
            SYSMON_CHANNEL,
            win32evtlog.EvtQueryChannelPath,
            "*",
        )
    except Exception as exc:
        _status_message = (
            "Sysmon is not installed, the Operational channel was not found, "
            f"or access was denied: {exc}"
        )
        return False
    finally:
        safe_evt_close(query_handle)

    _status_message = "Sysmon Operational channel is available."
    return True


def read_recent_sysmon_events(max_events: int = 10) -> list[dict[str, Any]]:
    """Read and parse up to ``max_events`` recent Sysmon events."""

    global _status_message

    if max_events <= 0:
        _status_message = "No events requested."
        return []
    if win32evtlog is None:
        _status_message = "pywin32 is unavailable; no Sysmon events were read."
        return []

    query_handle = None
    parsed_events: list[dict[str, Any]] = []
    try:
        query_handle = win32evtlog.EvtQuery(
            SYSMON_CHANNEL,
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
            "*",
        )

        while len(parsed_events) < max_events:
            try:
                event_handles = win32evtlog.EvtNext(
                    query_handle,
                    min(10, max_events - len(parsed_events)),
                )
            except Exception as exc:
                if _windows_error_code(exc) == 259:
                    break
                raise
            if not event_handles:
                break

            for event_handle in event_handles:
                try:
                    xml_text = win32evtlog.EvtRender(
                        event_handle,
                        win32evtlog.EvtRenderEventXml,
                    )
                    event = parse_sysmon_xml(xml_text)
                    event_id = event.get("EventID")
                    if event_id in _EVENT_TYPES:
                        event["event_type"] = _EVENT_TYPES[event_id]
                    parsed_events.append(event)
                except (ValueError, OSError):
                    continue
                finally:
                    safe_evt_close(event_handle)
    except Exception as exc:
        _status_message = (
            "Unable to read the Sysmon Operational channel. Confirm Sysmon is "
            f"installed and the current user has read access: {exc}"
        )
        return []
    finally:
        safe_evt_close(query_handle)

    _status_message = f"Read {len(parsed_events)} recent Sysmon event(s)."
    return parsed_events


def _windows_error_code(exc: Exception) -> int | None:
    """Extract a Windows error code from a pywin32 exception when available."""

    if exc.args and isinstance(exc.args[0], int):
        return exc.args[0]
    return getattr(exc, "winerror", None)
