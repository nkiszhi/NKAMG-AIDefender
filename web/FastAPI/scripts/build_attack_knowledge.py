"""Build the offline knowledge bundle from three official STIX bundles or TAXII exports."""

import argparse
import gzip
import hashlib
import json
from collections import Counter
from pathlib import Path


def build(paths, destination):
    objects = {}
    collections = []
    provenance = []
    for path in paths:
        raw = path.read_bytes()
        document = json.loads(raw)
        if document.get("more"):
            raise ValueError("Incomplete TAXII export")
        members = document["objects"]
        collection = [item for item in members if item["type"] == "x-mitre-collection"]
        if len(collection) != 1:
            raise ValueError("Expected one ATT&CK collection in each export")
        member_versions = {(item["id"], item.get("modified")) for item in members}
        if any((item["object_ref"], item.get("object_modified")) not in member_versions
               for item in collection[0]["x_mitre_contents"]):
            raise ValueError("Export is missing objects or versions listed in its official collection")
        collections.append({"name": collection[0]["name"], "version": collection[0]["x_mitre_version"]})
        domain = collection[0]["name"].split()[0].lower()
        version = collection[0]["x_mitre_version"]
        source_url = (f"https://github.com/mitre-attack/attack-stix-data/blob/master/"
                      f"{domain}-attack/{domain}-attack-{version}.json" if document.get("type") == "bundle" else
                      f"https://attack-taxii.mitre.org/api/v21/collections/{collection[0]['id']}/objects/")
        provenance.append({"file": path.name, "sha256": hashlib.sha256(raw).hexdigest(),
                           "source_url": source_url,
                           "objects": len(members), "types": dict(Counter(item["type"] for item in members)),
                           "collection_objects": len(collection[0]["x_mitre_contents"]),
                           "unavailable_collection_references": sum(
                               (item["object_ref"], item.get("object_modified")) not in member_versions
                               for item in collection[0]["x_mitre_contents"])})
        for item in members:
            if item["id"] in objects and objects[item["id"]].get("modified") != item.get("modified"):
                raise ValueError("Conflicting object versions across exports: " + item["id"])
            objects[item["id"]] = item
    versions = {item["version"] for item in collections}
    if len(versions) != 1 or {item["name"] for item in collections} != {
            "Enterprise ATT&CK", "Mobile ATT&CK", "ICS ATT&CK"}:
        raise ValueError("Expected three collections from the same ATT&CK release")
    tactics = {}
    external = {}
    for item in objects.values():
        reference = next((ref for ref in item.get("external_references", [])
                          if ref.get("source_name") == "mitre-attack" and ref.get("external_id")), {})
        external[item["id"]] = reference
        if item["type"] == "x-mitre-tactic":
            for domain in item.get("x_mitre_domains", []):
                tactics[(domain, item["x_mitre_shortname"])] = {
                    "id": reference.get("external_id"), "name": item["name"]}
    parents = {item["source_ref"]: item["target_ref"] for item in objects.values()
               if item["type"] == "relationship" and item.get("relationship_type") == "subtechnique-of"
               and not item.get("revoked")}
    entries = []
    for item in objects.values():
        if item["type"] not in {"attack-pattern", "x-mitre-tactic"}:
            continue
        reference = external[item["id"]]
        if not reference.get("external_id"):
            continue
        parent = objects.get(parents.get(item["id"]), {})
        for domain in item.get("x_mitre_domains", []):
            entries.append({"id": reference["external_id"], "stix_id": item["id"],
                            "name": item["name"], "domain": domain,
                            "type": "tactic" if item["type"] == "x-mitre-tactic" else
                                    "subtechnique" if item.get("x_mitre_is_subtechnique") else "technique",
                            "tactics": [tactics[(domain, phase["phase_name"])]
                                        for phase in item.get("kill_chain_phases", [])
                                        if (domain, phase["phase_name"]) in tactics],
                            "parent": {"id": external[parent["id"]].get("external_id"), "name": parent["name"]}
                                      if parent else None,
                            "revoked": bool(item.get("revoked")),
                            "deprecated": bool(item.get("x_mitre_deprecated")),
                            "description": item.get("description", ""),
                            "url": reference.get("url", "")})
    for entry in entries:
        if entry["revoked"] or entry["deprecated"]:
            continue
        if entry["type"] == "subtechnique" and not entry["parent"]:
            raise ValueError("Active subtechnique is missing its official parent: " + entry["id"])
        if entry["type"] != "tactic" and not entry["tactics"]:
            raise ValueError("Active technique is missing official tactics: " + entry["id"])
    bundle = {"version": versions.pop(), "collections": collections, "provenance": provenance,
              "entries": sorted(entries, key=lambda entry: (entry["domain"], entry["id"])),
              "objects": list(objects.values())}
    destination.parent.mkdir(parents=True, exist_ok=True)
    with gzip.GzipFile(filename=str(destination), mode="wb", mtime=0) as stream:
        stream.write(json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", type=Path, nargs=3)
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[1] / "knowledge" / "attack.json.gz")
    args = parser.parse_args()
    bundle = build(args.sources, args.output)
    print(json.dumps({"version": bundle["version"], "entries": len(bundle["entries"]),
                      "objects": len(bundle["objects"]), "output": str(args.output)}, ensure_ascii=False))
