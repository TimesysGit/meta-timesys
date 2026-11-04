# SPDX-License-Identifier: MIT

###########################################################################
#
# lib/tsmeta/spdx.py - Local SPDX conversion and rootfs-authoritative Vigiles JSON merging.
#
# Copyright (C) 2026 Lynx Software Technologies, Inc. All rights reserved.
#
# This source is released under the MIT License.
#
###########################################################################

"""
This module runs only in the selected Python 3.9+ environment, not in BitBake.
"""

import copy
import csv
import json
import os
import re
import tempfile

from tsmeta.constants import SPDX_VALID_FILE_TYPES, SPDX_VALID_VERSIONS


def _text(value):
    if value is None:
        return ""
    value = str(value)
    return "" if value in ("NONE", "NOASSERTION") else value


def _path(value, topdir):
    return os.path.realpath(
        value if os.path.isabs(value) else os.path.join(topdir, value)
    )


def _version(value):
    return _text(value).removeprefix("SPDX-")


def _unsupported(version=None, file_type=None):
    return "Unsupported SPDX %s. Allowed SPDX versions: %s. Allowed formats: %s." % (
        "version '%s'" % version if version else "format '%s'" % file_type,
        ", ".join(sorted(SPDX_VALID_VERSIONS)),
        ", ".join(SPDX_VALID_FILE_TYPES),
    )


def _choose_purl(candidates, version, warn, name):
    from packageurl import PackageURL

    valid = {}
    for candidate in candidates:
        try:
            if not isinstance(candidate, str):
                raise ValueError("expected a string")
            parsed = PackageURL.from_string(candidate)
            if not parsed.type or not parsed.name:
                raise ValueError("missing type or name")
            valid[parsed.to_string()] = parsed
        except (TypeError, ValueError) as exc:
            warn("Ignoring malformed PURL '%s': %s" % (candidate, exc))
    if not version:
        versions = {item.version for item in valid.values() if item.version}
        if len(versions) != 1:
            return "", None
        version = versions.pop()
        warn("Using version '%s' explicitly supplied by a PURL for package '%s'" % (version, name))
    # Release tags commonly prefix numeric versions with 'v'. Normalize only
    # for comparison; retain the supplied package version and PURL in output.
    comparison_version = re.sub(r"^v(?=\d)", "", version)
    matches = [
        key
        for key, item in valid.items()
        if item.version and re.sub(r"^v(?=\d)", "", item.version) == comparison_version
    ]
    if len(matches) > 1:
        warn("Multiple PURLs match version '%s'; omitting ambiguous PURL" % version)
    elif valid and not matches:
        warn("No supplied PURL matches version '%s'; omitting PURL" % version)
    if len(valid) > len(matches) and matches:
        warn("Discarding PURLs that do not match version '%s'" % version)
    return version, matches[0] if len(matches) == 1 else None


def _component(element_id, name, version, purls, cpes, warn, **fields):
    if not element_id or not isinstance(name, str) or not name.strip():
        raise ValueError("Package is missing its SPDX identity or name")
    version, purl = _choose_purl(purls, _text(version), warn, name)
    record = {
        "name": name,
        "version": version,
        "cve_version": version,
        # CVE_PRODUCT uses whitespace and ':' as special separators.
        "cve_product": name if not re.search(r"\s|:", name) else "",
        "license": fields.pop("license", "") or "unknown",
        "component_type": ["component"],
        "checksums": fields.pop("checksums", []),
        "dependencies": {"build": [], "runtime": []},
        "cpe_id": [],
    }
    from spdx_tools.spdx.validation.external_package_ref_validator import (
        CPE22TYPE_REGEX,
        CPE23TYPE_REGEX,
    )

    for cpe in cpes:
        if isinstance(cpe, str) and (
            re.fullmatch(CPE23TYPE_REGEX, cpe) or re.fullmatch(CPE22TYPE_REGEX, cpe)
        ):
            record["cpe_id"].append(cpe)
        else:
            warn("Ignoring malformed CPE '%s'" % cpe)
    record["cpe_id"] = sorted(set(record["cpe_id"]))
    if purl:
        record["purl"] = purl
    for key, value in fields.items():
        if _text(value):
            record[key] = _text(value)
    return {"id": element_id, "record": record}


def _parse2(path, file_type, warn):
    from spdx_tools.spdx.parser.json import json_parser
    from spdx_tools.spdx.parser.rdf import rdf_parser
    from spdx_tools.spdx.parser.tagvalue import tagvalue_parser
    from spdx_tools.spdx.parser.xml import xml_parser
    from spdx_tools.spdx.parser.yaml import yaml_parser
    from spdx_tools.spdx.validation.document_validator import (
        validate_full_spdx_document,
    )
    from spdx_tools.spdx.validation.external_package_ref_validator import (
        validate_external_package_ref,
    )

    parsers = {
        "JSON": json_parser,
        "RDFXML": rdf_parser,
        "TAG": tagvalue_parser,
        "XML": xml_parser,
        "YAML": yaml_parser,
    }
    doc = parsers[file_type].parse_from_file(path)
    version = _version(doc.creation_info.spdx_version)
    if version not in ("2.2", "2.3"):
        raise ValueError(_unsupported(version=version))
    for pkg in doc.packages:
        references = []
        for external in pkg.external_references:
            issues = validate_external_package_ref(
                external, pkg.spdx_id, doc.creation_info.spdx_version
            )
            if issues and external.reference_type in ("purl", "cpe22Type", "cpe23Type"):
                warn(
                    "Ignoring malformed optional identifier '%s': %s"
                    % (
                        external.locator,
                        "; ".join(issue.validation_message for issue in issues),
                    )
                )
            else:
                references.append(external)
        pkg.external_references = references
    issues = validate_full_spdx_document(doc)
    if issues:
        raise ValueError(
            "Invalid SPDX document: %s"
            % "; ".join(item.validation_message for item in issues)
        )
    namespace = doc.creation_info.document_namespace
    external = {
        item.document_ref_id: item.document_uri
        for item in doc.creation_info.external_document_refs
    }

    def ref(element_id):
        element_id = str(element_id)
        if element_id.startswith("DocumentRef-") and ":" in element_id:
            document_id, element_id = element_id.split(":", 1)
            return "%s#%s" % (external.get(document_id, document_id), element_id)
        return "%s#%s" % (namespace, element_id)

    components = []
    for pkg in doc.packages:
        purls = [
            item.locator
            for item in pkg.external_references
            if item.reference_type == "purl"
        ]
        cpes = [
            item.locator
            for item in pkg.external_references
            if item.reference_type in ("cpe22Type", "cpe23Type")
        ]
        supplier = pkg.supplier
        supplier = (
            "%s: %s" % (supplier.actor_type.name.title(), supplier.name)
            if hasattr(supplier, "actor_type")
            else _text(supplier)
        )
        components.append(
            _component(
                ref(pkg.spdx_id),
                pkg.name,
                pkg.version,
                purls,
                cpes,
                warn,
                license=_text(pkg.license_concluded) or _text(pkg.license_declared),
                package_supplier=supplier,
                download_location=pkg.download_location,
                homepage=pkg.homepage,
                summary=pkg.summary,
                release_date=pkg.release_date.isoformat() if pkg.release_date else None,
                checksums=[
                    {"algorithm": item.algorithm.name, "checksum_value": item.value}
                    for item in pkg.checksums
                ],
            )
        )
    edges = []
    roots = set()
    dependency_targets = set()
    for rel in doc.relationships:
        kind = rel.relationship_type.name
        start, end = ref(rel.spdx_element_id), ref(rel.related_spdx_element_id)
        if kind == "DESCRIBES" and rel.spdx_element_id == doc.creation_info.spdx_id:
            roots.add(end)
        elif kind == "DESCRIBED_BY" and rel.related_spdx_element_id == doc.creation_info.spdx_id:
            roots.add(start)
        if kind == "DEPENDS_ON":
            dependency_targets.add(end)
        elif kind == "DEPENDENCY_OF" or kind.endswith("_DEPENDENCY_OF"):
            dependency_targets.add(start)
        if kind in ("BUILD_DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF"):
            edges.append(
                (end, start, "build" if kind == "BUILD_DEPENDENCY_OF" else "runtime")
            )
        elif kind == "DEPENDS_ON":
            edges.append((start, end, "runtime"))
        elif kind == "DEPENDENCY_OF":
            edges.append((end, start, "runtime"))
    return {
        "id": namespace,
        "version": version,
        "components": components,
        "edges": edges,
        "roots": sorted(roots),
        "dependency_targets": sorted(dependency_targets),
    }


def _parse3(data, warn):
    from spdx_python_model import v3_0_1 as model

    context = data.get("@context")
    contexts = context if isinstance(context, list) else [context]
    if "https://spdx.org/rdf/3.0.1/spdx-context.jsonld" not in contexts:
        raise ValueError(
            "Unsupported SPDX JSON-LD context; allowed SPDX versions: %s"
            % ", ".join(sorted(SPDX_VALID_VERSIONS))
        )
    objects = model.SHACLObjectSet()
    model.JSONLDDeserializer().deserialize_data(data, objects)
    missing = objects.link()
    if missing:
        warn("Unresolved SPDX references: %s" % ", ".join(sorted(missing)))
    for info in objects.foreach_type(model.CreationInfo):
        if info.specVersion != "3.0.1":
            raise ValueError(_unsupported(version=info.specVersion))

    def ident(obj):
        return obj if isinstance(obj, str) else getattr(obj, "_id", None)

    def resolve(obj):
        return objects.find_by_id(obj) if isinstance(obj, str) else obj

    licenses = {}
    edges = []
    dependency_targets = set()
    for rel in objects.foreach_type(model.Relationship):
        kind = (rel.relationshipType or "").rsplit("/", 1)[-1]
        start = ident(rel.from_)
        for target in rel.to:
            end = ident(target)
            if kind in ("hasConcludedLicense", "hasDeclaredLicense"):
                target = resolve(target)
                expression = _text(
                    getattr(target, "simplelicensing_licenseExpression", None)
                )
                if expression:
                    licenses.setdefault(start, {}).setdefault(kind, []).append(
                        expression
                    )
            if kind == "dependsOn":
                dependency_targets.add(end)
                scope = (getattr(rel, "scope", "") or "").rsplit("/", 1)[-1]
                if scope in ("build", "runtime"):
                    edges.append((start, end, scope))
                elif not scope:
                    edges.append((start, end, "runtime"))
    components = []
    for pkg in objects.foreach_type(model.software_Package):
        purls = [pkg.software_packageUrl] if pkg.software_packageUrl else []
        cpes = []
        for external in pkg.externalIdentifier:
            external = resolve(external)
            kind = (getattr(external, "externalIdentifierType", "") or "").rsplit(
                "/", 1
            )[-1]
            if kind == "packageUrl":
                purls.append(external.identifier)
            elif kind in ("cpe22", "cpe23"):
                cpes.append(external.identifier)
        checksums = []
        for item in pkg.verifiedUsing:
            item = resolve(item)
            if isinstance(item, model.Hash) and item.algorithm and item.hashValue:
                algorithm = item.algorithm.rsplit("/", 1)[-1].replace("-", "").upper()
                checksums.append(
                    {"algorithm": algorithm, "checksum_value": item.hashValue}
                )
        supplier = resolve(pkg.suppliedBy)
        if isinstance(supplier, (model.Organization, model.Person)):
            supplier = "%s: %s" % (
                (
                    "Organization"
                    if isinstance(supplier, model.Organization)
                    else "Person"
                ),
                supplier.name,
            )
        else:
            supplier = ""
        assertions = licenses.get(ident(pkg), {})
        expressions = (
            assertions.get("hasConcludedLicense")
            or assertions.get("hasDeclaredLicense")
            or []
        )
        if len(set(expressions)) > 1:
            warn(
                "Multiple license assertions for '%s'; using unknown scalar license"
                % pkg.name
            )
        components.append(
            _component(
                ident(pkg),
                pkg.name,
                pkg.software_packageVersion,
                purls,
                cpes,
                warn,
                license=expressions[0] if len(set(expressions)) == 1 else "unknown",
                package_supplier=supplier,
                download_location=pkg.software_downloadLocation,
                homepage=pkg.software_homePage,
                summary=pkg.summary,
                checksums=checksums,
                release_date=pkg.releaseTime.isoformat() if pkg.releaseTime else None,
            )
        )
    documents = sorted(
        ident(item) for item in objects.foreach_type(model.SpdxDocument) if ident(item)
    )
    roots = {ident(root) for item in objects.foreach_type(model.SpdxDocument)
             for root in item.rootElement if ident(root)}
    return {
        "id": documents[0] if documents else "SPDX-3.0.1",
        "version": "3.0.1",
        "components": components,
        "edges": edges,
        "roots": sorted(roots),
        "dependency_targets": sorted(dependency_targets),
    }


def _parse2_snapshot(text, file_type, warn):
    # Parse the bytes already read rather than reopening a changing build output.
    with tempfile.NamedTemporaryFile(
        mode="w+", encoding="utf-8", suffix=".spdx"
    ) as snapshot:
        snapshot.write(text)
        snapshot.flush()
        return _parse2(snapshot.name, file_type, warn)


def parse_document(path, warn, debug=False):
    suffix = os.path.splitext(path)[1].lower()
    if suffix in (".xls", ".xlsx"):
        raise ValueError(_unsupported(file_type=suffix))
    with open(path, encoding="utf-8-sig") as stream:
        text = stream.read()
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        file_type = "JSON"
        try:
            data = json.loads(text)
        except ValueError:
            import yaml

            data = yaml.safe_load(text)
            if not isinstance(data, dict) or _version(data.get("spdxVersion")) not in (
                "2.2",
                "2.3",
            ):
                raise ValueError("Invalid SPDX JSON/YAML document")
            file_type = "YAML"
        if not isinstance(data, dict):
            raise ValueError("SPDX document must be an object")
        if "@context" in data or "@graph" in data:
            doc = _parse3(data, warn)
        else:
            version = _version(data.get("spdxVersion"))
            if version not in ("2.2", "2.3"):
                raise ValueError(_unsupported(version=version or "missing"))
            doc = _parse2_snapshot(text, file_type, warn)
    else:
        if stripped.startswith("<"):
            if re.search(r"<!\s*(DOCTYPE|ENTITY)\b", text, re.I):
                raise ValueError(
                    "XML external entities and document types are not supported"
                )
            file_type = (
                "RDFXML"
                if "http://www.w3.org/1999/02/22-rdf-syntax-ns#" in text
                else "XML"
            )
        elif suffix in (".yaml", ".yml") or re.search(
            r"""(?m)^\s*["']?spdxVersion["']?\s*:""", text
        ):
            import yaml

            data = yaml.safe_load(text)
            version = (
                _version(data.get("spdxVersion"))
                if isinstance(data, dict)
                else "missing"
            )
            if version not in ("2.2", "2.3"):
                raise ValueError(_unsupported(version=version))
            file_type = "YAML"
        elif re.search(r"^SPDXVersion:\s*", text, re.M):
            file_type = "TAG"
        else:
            raise ValueError(_unsupported(file_type=suffix or "unknown"))
        doc = _parse2_snapshot(text, file_type, warn)
    if not doc["components"]:
        raise ValueError("SPDX document contains no importable packages")
    ids = [item["id"] for item in doc["components"]]
    if len(ids) != len(set(ids)):
        raise ValueError("SPDX document contains duplicate package identifiers")
    if debug:
        doc["source_text"] = text
    return doc


def _parent(selector, manifest, warn, excluded):
    root = {
        "type": "image",
        "key": manifest.get("root_component", {}).get(
            "name", manifest.get("image", "")
        ),
    }
    if not selector:
        return root
    if isinstance(selector, dict) and selector.get("type") == "image":
        return root
    if isinstance(selector, dict) and selector.get("type") in (
        "package",
        "application",
    ):
        record = manifest.get("packages", {}).get(selector.get("key"))
        if (
            record
            and record.get("name", selector["key"]).strip().lower().replace(" ", "-")
            not in excluded
        ):
            return {"type": selector["type"], "key": selector["key"]}
    warn("Requested parent could not be resolved; attaching to image root")
    return root


def _merge(manifest, doc, excluded, include_closed, parent, warn):
    result = copy.deepcopy(manifest)
    packages = result.setdefault("packages", {})
    targets = {}
    added = set()
    for item in sorted(
        doc["components"],
        key=lambda value: (
            value["record"]["name"],
            value["record"]["version"],
            value["id"],
        ),
    ):
        record = copy.deepcopy(item["record"])
        name, version = record["name"], record["version"]
        if not version:
            warn("Skipping package '%s' (%s): no version or unique supplied PURL version" % (name, item["id"]))
            targets[item["id"]] = None
            continue
        if name.strip().lower().replace(" ", "-") in excluded or (
            not include_closed and record["license"].upper() == "CLOSED"
        ):
            targets[item["id"]] = None
            continue
        matches = [
            key
            for key, value in packages.items()
            if key == name or value.get("name") == name
        ]
        if len(matches) > 1:
            raise ValueError(
                "Package name '%s' matches multiple authoritative image records" % name
            )
        base_key = matches[0] if matches else name
        base = packages.get(base_key)
        if base and version in (base.get("version"), base.get("cve_version")):
            conflicts = [
                field
                for field in ("purl", "cpe_id", "license", "package_supplier")
                if base.get(field)
                and record.get(field)
                and base[field] != record[field]
            ]
            if conflicts:
                warn(
                    "Keeping existing '%s' version '%s' metadata; conflicting fields: %s"
                    % (name, version, ", ".join(conflicts))
                )
            targets[item["id"]] = ("package", base_key, version)
            continue
        additional = result.get("additional_packages", {}).get(name, [])
        if version in additional:
            targets[item["id"]] = ("additional", name, version)
            continue
        if base:
            versions = result.setdefault("additional_packages", {}).setdefault(name, [])
            versions.append(version)
            versions.sort()
            result.setdefault("additional_licenses", {}).setdefault(
                name + version, record["license"]
            )
            if record.get("release_date"):
                result.setdefault("additional_packages_info", {}).setdefault(
                    name + version, {}
                ).setdefault("release_date", record["release_date"])
            targets[item["id"]] = ("additional", name, version)
            warn(
                "Added alternate version '%s' of '%s' to additional_packages; per-version PURL and relationship metadata cannot be represented there"
                % (version, name)
            )
        else:
            record.setdefault("annotations", []).append(
                {
                    "annotationType": "OTHER",
                    "annotator": "Tool: meta-timesys",
                    "comment": json.dumps(
                        {
                            "external_spdx": {
                                "document": doc["id"],
                                "element": item["id"],
                                "parent": parent,
                            }
                        },
                        sort_keys=True,
                    ),
                }
            )
            packages[name] = record
            added.add(name)
            targets[item["id"]] = ("package", name, version)
    return result, targets, added


def _attach_parents(manifest, accepted, registry, warn):
    # Include both authoritative output edges and supplied edges in cycle checks.
    # Supplied edges may be absent from output when their source reuses an image
    # record whose dependencies remain authoritative.
    graph = {}
    for key, record in manifest.get("packages", {}).items():
        dependencies = record.get("dependencies", {})
        graph[key] = set(dependencies.get("build", []) + dependencies.get("runtime", []))
    for entry in accepted:
        for start, end, kind in entry["document"]["edges"]:
            source, target = registry.get(start), registry.get(end)
            if source and target and source[0] == target[0] == "package":
                graph.setdefault(source[1], set()).add(target[1])

    def reaches(start, end):
        pending = [start]
        seen = set()
        while pending:
            node = pending.pop()
            if node == end:
                return True
            if node not in seen:
                seen.add(node)
                pending.extend(graph.get(node, ()))
        return False

    for entry in accepted:
        doc = entry["document"]
        # Dependency targets, including build-only or unrepresentable scopes,
        # must never be promoted to direct runtime children of the parent.
        incoming = set(doc["dependency_targets"])
        candidates = set(doc["roots"]) if doc["roots"] else {
            item["id"] for item in doc["components"]
        }
        targets = [registry.get(element_id) for element_id in candidates - incoming]
        incoming_keys = {target[1] for element_id in incoming
                         for target in [registry.get(element_id)]
                         if target and target[0] == "package"}
        children = sorted({target[1] for target in targets
                           if target and target[0] == "package" and target[1] not in incoming_keys})
        parent = entry["parent"]
        if parent["type"] == "image":
            parent_key = ("image", parent["key"])
            parent_record = manifest.get("root_component")
            if parent_record:
                dependencies = parent_record.get("dependencies", {})
                graph.setdefault(parent_key, set()).update(
                    dependencies.get("build", []) + dependencies.get("runtime", []))
        else:
            parent_key = parent["key"]
            parent_record = manifest["packages"][parent_key]
        for child in children:
            if reaches(parent_key, child):
                continue
            if reaches(child, parent_key):
                warn("%s: Skipping parent attachment '%s' -> '%s': would create a dependency cycle"
                     % (entry["path"], parent["key"], child))
                continue
            if parent_record is None:
                parent_record = {"name": parent["key"]}
                manifest["root_component"] = parent_record
            edges = parent_record.setdefault("dependencies", {}).setdefault("runtime", [])
            edges.append(child)
            edges.sort()
            graph.setdefault(parent_key, set()).add(child)
        if not children and any(target and target[0] == "package"
                                for target in entry["targets"].values()):
            warn("%s: No representable package entry point; parent attachment skipped"
                 % entry["path"])


def import_sboms(request):
    original = request["manifest"]
    result = copy.deepcopy(original)
    warnings = []
    failures = []
    summary = {"accepted": 0, "skipped": 0}
    try:
        from spdx_tools.spdx.parser import parse_anything
        from spdx_python_model import v3_0_1
        from packageurl import PackageURL
    except Exception as exc:
        message = (
            "SPDX parser dependencies are unavailable in the selected Python runtime: %s; skipping external SPDX merge"
            % exc
        )
        return {
            "manifest": original,
            "warnings": [message],
            "failures": [message],
            "summary": "External SPDX merge skipped: missing parser dependencies.",
        }
    topdir = request.get("topdir", os.getcwd())
    excluded = set()
    for filename in request.get("exclude_files", []):
        try:
            with open(_path(filename, topdir), newline="") as stream:
                for row in csv.reader(stream):
                    if row and row[0].strip() and not row[0].lstrip().startswith("#"):
                        excluded.add(row[0].strip().lower().replace(" ", "-"))
        except (OSError, UnicodeError, csv.Error) as exc:
            message = "Could not read external package exclusions '%s': %s" % (
                filename,
                exc,
            )
            return {
                "manifest": original,
                "warnings": [message],
                "failures": [message],
                "summary": "External SPDX merge skipped: exclusions could not be read.",
            }
    try:
        mapping = request.get("parents", {})
        if isinstance(mapping, str):
            mapping = json.loads(mapping)
        if not isinstance(mapping, dict):
            raise ValueError("expected a JSON object")
        mapping = {_path(key, topdir): value for key, value in mapping.items()}
    except (ValueError, TypeError) as exc:
        warnings.append(
            "Invalid external SBOM parent mapping: %s; using image root" % exc
        )
        mapping = {}
    seen = set()
    accepted = []
    registry = {}
    owned = set()
    for filename in request.get("paths", []):
        path = _path(filename, topdir)
        if path in seen:
            continue
        seen.add(path)
        notes = []
        warn = notes.append
        try:
            doc = parse_document(path, warn, bool(request.get("debug_dir")))
            parent = _parent(mapping.get(path), result, warn, excluded)
            candidate, targets, added = _merge(
                result, doc, excluded, request.get("include_closed", True), parent, warn
            )
            for element_id, target in targets.items():
                if element_id in registry and registry[element_id] != target:
                    raise ValueError(
                        "Conflicting reused SPDX identity '%s'" % element_id
                    )
            result = candidate
            registry.update(targets)
            owned.update(added)
            accepted.append(
                {
                    "path": path,
                    "document": doc,
                    "targets": targets,
                    "parent": parent,
                    "requested_parent": mapping.get(path),
                }
            )
            summary["accepted"] += 1
        except Exception as exc:
            warn("Skipping document: %s" % exc)
            failures.append("%s: %s" % (filename, exc))
            summary["skipped"] += 1
        warnings.extend("%s: %s" % (filename, note) for note in notes)
    for path in sorted(set(mapping) - seen):
        warnings.append("Parent mapping references an unlisted input '%s'" % path)
    for entry in accepted:
        for start, end, kind in entry["document"]["edges"]:
            source, target = registry.get(start), registry.get(end)
            if source and target and source[0] == target[0] == "package":
                if source[1] in owned and source[1] != target[1]:
                    edges = result["packages"][source[1]]["dependencies"][kind]
                    if target[1] not in edges:
                        edges.append(target[1])
                        edges.sort()
            elif source or target:
                warnings.append(
                    "%s: Dependency reference cannot be represented after exclusions/additional-version mapping: %s -> %s"
                    % (entry["path"], start, end)
                )
    _attach_parents(result, accepted, registry, warnings.append)
    if request.get("debug_dir"):
        try:
            os.makedirs(request["debug_dir"], exist_ok=True)
            name = re.sub(
                r"[^A-Za-z0-9_.-]", "_", request.get("debug_name", "external-spdx")
            )
            fd, path = tempfile.mkstemp(prefix=name + "-", dir=request["debug_dir"])
            try:
                with os.fdopen(fd, "w") as stream:
                    json.dump(
                        {
                            "documents": accepted,
                            "warnings": warnings,
                            "summary": summary,
                        },
                        stream,
                        sort_keys=True,
                        indent=2,
                    )
                os.replace(
                    path,
                    os.path.join(request["debug_dir"], name + "-external-spdx.json"),
                )
            finally:
                if os.path.exists(path):
                    os.unlink(path)
        except (OSError, ValueError) as exc:
            warnings.append("Could not write external SPDX debug output: %s" % exc)
    return {
        "manifest": result,
        "warnings": warnings,
        "failures": failures,
        "summary": "External SPDX merge: %d accepted, %d skipped documents."
        % (summary["accepted"], summary["skipped"]),
    }
