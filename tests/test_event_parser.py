"""Tests for parsing synthetic Sysmon XML events."""

from argus.event_parser import parse_sysmon_xml


PROCESS_CREATE_XML = r"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1</EventID>
    <Computer>ARGUS-TEST</Computer>
  </System>
  <EventData>
    <Data Name="UtcTime">2026-06-11 12:00:00.000</Data>
    <Data Name="ProcessGuid">{11111111-1111-1111-1111-111111111111}</Data>
    <Data Name="ProcessId">4120</Data>
    <Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
    <Data Name="CommandLine">powershell.exe -NoProfile</Data>
    <Data Name="User">ARGUS-TEST\analyst</Data>
    <Data Name="ParentImage">C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE</Data>
    <Data Name="ParentCommandLine">WINWORD.EXE test-document.docm</Data>
  </EventData>
</Event>
"""

PROCESS_ACCESS_XML = r"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>10</EventID>
    <Computer>ARGUS-TEST</Computer>
  </System>
  <EventData>
    <Data Name="UtcTime">2026-06-11 12:01:00.000</Data>
    <Data Name="ProcessGuid">{22222222-2222-2222-2222-222222222222}</Data>
    <Data Name="ProcessId">2844</Data>
    <Data Name="Image">C:\Program Files\ArgusTest\diagnostic.exe</Data>
    <Data Name="TargetImage">C:\Windows\System32\lsass.exe</Data>
    <Data Name="GrantedAccess">0x1010</Data>
    <Data Name="User">NT AUTHORITY\SYSTEM</Data>
  </EventData>
</Event>
"""

FILE_CREATE_XML = r"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>11</EventID>
    <Computer>ARGUS-TEST</Computer>
  </System>
  <EventData>
    <Data Name="UtcTime">2026-06-11 12:02:00.000</Data>
    <Data Name="ProcessGuid">{33333333-3333-3333-3333-333333333333}</Data>
    <Data Name="ProcessId">5100</Data>
    <Data Name="Image">C:\Python311\python.exe</Data>
    <Data Name="TargetFilename">C:\Users\Owner\Documents\Projects\argus-mini-edr\data\sandbox\dummy-0001.txt</Data>
    <Data Name="CreationUtcTime">2026-06-11 12:02:00.000</Data>
    <Data Name="User">ARGUS-TEST\analyst</Data>
  </EventData>
</Event>
"""


def test_parse_process_create_sysmon_xml() -> None:
    event = parse_sysmon_xml(PROCESS_CREATE_XML)

    assert event == {
        "EventID": 1,
        "Computer": "ARGUS-TEST",
        "UtcTime": "2026-06-11 12:00:00.000",
        "ProcessGuid": "{11111111-1111-1111-1111-111111111111}",
        "ProcessId": "4120",
        "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "CommandLine": "powershell.exe -NoProfile",
        "User": r"ARGUS-TEST\analyst",
        "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        "ParentCommandLine": "WINWORD.EXE test-document.docm",
    }


def test_parse_process_access_sysmon_xml() -> None:
    event = parse_sysmon_xml(PROCESS_ACCESS_XML)

    assert event["EventID"] == 10
    assert isinstance(event["EventID"], int)
    assert event["Image"] == r"C:\Program Files\ArgusTest\diagnostic.exe"
    assert event["TargetImage"] == r"C:\Windows\System32\lsass.exe"
    assert event["GrantedAccess"] == "0x1010"
    assert event["User"] == r"NT AUTHORITY\SYSTEM"


def test_parse_file_create_sysmon_xml() -> None:
    event = parse_sysmon_xml(FILE_CREATE_XML)

    assert event["EventID"] == 11
    assert event["event_type"] == "file_create"
    assert event["TargetFilename"] == (
        r"C:\Users\Owner\Documents\Projects\argus-mini-edr\data\sandbox"
        r"\dummy-0001.txt"
    )
    assert event["CreationUtcTime"] == "2026-06-11 12:02:00.000"
    assert event["ProcessGuid"] == "{33333333-3333-3333-3333-333333333333}"


def test_parse_sysmon_xml_handles_missing_fields() -> None:
    event = parse_sysmon_xml(
        """
        <Event>
          <System>
            <EventID>custom-event</EventID>
            <Computer>ARGUS-TEST</Computer>
          </System>
          <EventData>
            <Data Name="Image"></Data>
          </EventData>
        </Event>
        """
    )

    assert event == {"EventID": "custom-event", "Computer": "ARGUS-TEST"}
