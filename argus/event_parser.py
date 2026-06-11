"""Parsers for Windows telemetry event formats."""

from xml.etree import ElementTree

SYSMON_FIELDS = {
    "UtcTime",
    "User",
    "Image",
    "CommandLine",
    "ParentImage",
    "ParentCommandLine",
    "ProcessGuid",
    "ProcessId",
    "TargetFilename",
    "CreationUtcTime",
    "TargetImage",
    "GrantedAccess",
    "DestinationIp",
    "DestinationPort",
}


def parse_sysmon_xml(xml_text: str) -> dict[str, object]:
    """Parse one Sysmon XML event into a dictionary of relevant fields."""

    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid Sysmon XML event") from exc

    event: dict[str, object] = {}

    for element in root.iter():
        name = _local_name(element.tag)
        text = (element.text or "").strip()

        if name == "EventID" and text and "EventID" not in event:
            event["EventID"] = _integer_when_possible(text)
        elif name == "Computer" and text and "Computer" not in event:
            event["Computer"] = text
        elif name == "Data":
            field_name = element.attrib.get("Name")
            if field_name in SYSMON_FIELDS and text:
                event[field_name] = text

    if event.get("EventID") == 11:
        event["event_type"] = "file_create"

    return event


def _local_name(tag: str) -> str:
    """Remove an XML namespace from an element tag."""

    return tag.rsplit("}", 1)[-1]


def _integer_when_possible(value: str) -> int | str:
    try:
        return int(value)
    except ValueError:
        return value
