#!/usr/bin/env python3
"""Compare the complete IRRd GraphQL wire contract on the isolated oracle fixtures."""
import argparse
import http.client
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

# Only synthetic fixture keys are used. One row covers each concrete RPSL type.
MAIN = "DIFFERENTIAL"
EXTRA = "QUERY-LOOKUP"
OBJECTS = {
    "RPSLAsBlock": (MAIN, "AS64496 - AS64511"),
    "RPSLAsSet": (EXTRA, "AS-ROOT"),
    "RPSLAutNum": (EXTRA, "AS64496"),
    "RPSLDomain": (MAIN, "2.0.192.IN-ADDR.ARPA"),
    "RPSLFilterSet": (MAIN, "AS64496:FLTR-DEMO"),
    "RPSLInet6Num": (EXTRA, "2001:DB8::/32"),
    "RPSLInetRtr": (MAIN, "R1.EXAMPLE"),
    "RPSLInetnum": (EXTRA, "192.0.2.0 - 192.0.2.255"),
    "RPSLIrt": (EXTRA, "IRT-EXAMPLE"),
    "RPSLKeyCert": (EXTRA, "PGPKEY-DEADBEEF"),
    "RPSLMntner": (EXTRA, "EXAMPLE-MNT"),
    "RPSLOrganisation": (MAIN, "ORG-DIFFERENTIAL"),
    "RPSLPeeringSet": (MAIN, "AS64496:PRNG-DEMO"),
    "RPSLPerson": (EXTRA, "OP1-EXAMPLE"),
    "RPSLRole": (EXTRA, "NP1-EXAMPLE"),
    "RPSLRoute": (EXTRA, "192.0.2.0/25AS64496"),
    "RPSLRoute6": (EXTRA, "2001:DB8:100::/48AS64496"),
    "RPSLRouteSet": (EXTRA, "RS-EXAMPLE"),
    "RPSLRtrSet": (MAIN, "AS64496:RTRS-DEMO"),
}


class Endpoint:
    def __init__(self, url, reference=False):
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.hostname or not parts.port or parts.username:
            raise ValueError("supply an explicit HTTP address and port")
        address = ipaddress.ip_address(parts.hostname)
        if not address.is_loopback and not (reference and any(
                address in ipaddress.ip_network(block)
                for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
            raise ValueError("use only a local candidate and an isolated reference")
        self.address = str(address)
        self.port = parts.port
        self.reference = reference
        self.version = None
        self.import_windows = {}

    def request(self, query, variables=None):
        connection = http.client.HTTPConnection(self.address, self.port, timeout=15)
        headers = {"Content-Type": "application/json"}
        if self.reference:
            # The isolated Compose fixture restricts Host to its configured URL.
            headers["Host"] = "127.0.0.1:8000"
        try:
            connection.request("POST", "/graphql/",
                               json.dumps({"query": query, "variables": variables or {}}), headers)
            response = connection.getresponse()
            self.version = response.getheader("Server")
            raw = response.read(1_048_577)
            if response.status not in (200, 400) or len(raw) > 1_048_576:
                raise RuntimeError(f"unexpected HTTP status or size for {query}")
            return json.loads(raw)
        finally:
            connection.close()

    def execute(self, query, variables=None):
        result = self.request(query, variables)
        if result.get("errors"):
            raise AssertionError((query, result["errors"]))
        return result["data"]


def signature(info):
    if info["kind"] == "NON_NULL":
        return signature(info["ofType"]) + "!"
    if info["kind"] == "LIST":
        return "[" + signature(info["ofType"]) + "]"
    return info["name"]


def schema(endpoint):
    types = endpoint.execute("{__schema{types{name kind}}}")["__schema"]["types"]
    result = {}
    shape = "kind name ofType{kind name ofType{kind name ofType{kind name}}}"
    for node in types:
        name, kind = node["name"], node["kind"]
        if name.startswith("__"):
            continue
        result[name] = record = {"kind": kind}
        if kind == "SCALAR":
            continue
        head = '{__type(name:"' + name + '"){'
        metadata = endpoint.execute(head + "interfaces{name}possibleTypes{name}enumValues{name}"
                                    "fields{name type{" + shape + "}}}}")["__type"]
        for item in ["interfaces", "possibleTypes", "enumValues"]:
            if metadata.get(item):
                record[item] = sorted(x["name"] for x in metadata[item])
        if metadata.get("fields"):
            record["fields"] = {f["name"]: signature(f["type"]) for f in metadata["fields"]}
            detail = endpoint.execute(head + "fields{name args{name defaultValue type{" + shape + "}}}}}")["__type"]
            record["args"] = {field["name"] + "." + arg["name"]:
                              [signature(arg["type"]), arg["defaultValue"]]
                              for field in detail["fields"] for arg in field["args"]}
    return result


def contract(spec):
    result = {}
    for name, info in spec.items():
        for item, content in info.items():
            if item in ("args", "fields"):
                for member, signature_value in content.items():
                    result[f"{name}.{item}.{member}"] = signature_value
            else:
                result[f"{name}.{item}"] = content
    return result


def text_attributes(text):
    # Compare all logical attributes except credentials, which the candidate
    # completely removes from unprivileged text. Do not discard other lines.
    pairs = []
    for line in text.splitlines():
        if line:
            field, value = line.split(":", 1)
            if field.lower() != "auth":
                value = value.strip()
                if field == "members":
                    value = ",".join(item.strip() for item in value.split(","))
                if field == "local-as":
                    value = "AS" + str(int(value[2:]))
                pairs.append([field, value])
    return pairs


def checked_time(value, earliest=None, latest=None):
    if not isinstance(value, str):
        raise AssertionError("expected an updated time on a freshly imported object")
    stamp = datetime.fromisoformat(value)
    if str(stamp) != value or stamp.utcoffset() != timedelta(0):
        raise AssertionError(("unexpected IRRd UTC timestamp", value))
    if earliest is not None and stamp < earliest:
        raise AssertionError("object predates the measured write")
    if stamp > (latest or datetime.now(timezone.utc)):
        raise AssertionError("object timestamp is later than the measured write")
    return stamp


def compare_objects(reference, candidate, upstream):
    fields = 0
    differences = []
    timestamps = [{}, {}]
    for typename, (source, pk) in sorted(OBJECTS.items()):
        names = upstream[typename]["fields"]
        simple = [field for field in names if field != "journal" and not field.endswith("Objs")]
        groups = [[(field, field) for field in simple[index:index + 12]]
                  for index in range(0, len(simple), 12)]
        for field, ty in names.items():
            if field.endswith("Objs"):
                child = "__typename rpslPk source"
                if ty == "[RPSLContactUnion!]":
                    child = "__typename ... on RPSLContact { rpslPk source nicHdl }"
                groups.append([(field, field + "{" + child + "}")])
        for group in groups:
            query = ('query Object($key:[String!],$src:[String!]){'
                     'rpslObjects(rpslPk:$key,sources:$src){__typename ... on ' + typename +
                     '{' + ' '.join(q for _, q in group) + '}}}')
            data = []
            for endpoint in [reference, candidate]:
                result = endpoint.execute(query, {"key": [pk], "src": [source]})["rpslObjects"]
                if len(result) != 1 or result[0]["__typename"] != typename:
                    raise AssertionError((typename, "missing fixture or incorrect type", pk))
                data.append(result[0])
            for field, _ in group:
                fields += 1
                identity = typename + "." + field
                left, right = [row[field] for row in data]
                if field == "updated":
                    # Independent databases write at different instants. Validate
                    # both clocks against the actual fixture import interval.
                    for index, (endpoint, value) in enumerate(zip([reference, candidate], [left, right])):
                        checked_time(value, *endpoint.import_windows.get(source, ()))
                        repeat = endpoint.execute(objects("sources:" + json.dumps(source),
                                                          "rpslPk:" + json.dumps(pk), "at:updated"))
                        if repeat["rpslObjects"] != [{"at": value}]:
                            raise AssertionError((identity, "row time changed on read"))
                        timestamps[index][typename] = value
                    continue
                if field == "objectText":
                    if any(line.lower().startswith("auth:") for line in right.splitlines()):
                        raise AssertionError("unredacted candidate object text")
                    left, right = text_attributes(left), text_attributes(right)
                if left != right:
                    differences.append({"field": identity, "reference": left, "candidate": right})
    for endpoint, times in zip([reference, candidate], timestamps):
        if set(times) != set(OBJECTS):
            raise AssertionError("missing updated field for a class")
        query = ('{rpslObjects(sources:"QUERY-LOOKUP",rpslPk:"AS64496"){...on RPSLAutNum'
                 '{adminCObjs{...on RPSLContact{nicHdl updated}}}}}')
        rows = endpoint.execute(query)['rpslObjects']
        if rows != [{"adminCObjs": [{"nicHdl": "OP1-EXAMPLE", "updated": times["RPSLPerson"]}]}]:
            raise AssertionError("nested contact timestamp differs from its exact lookup")
    return {
        "checked": fields,
        "matching": fields - len(differences),
        "unavailable_timestamp_count": len(OBJECTS) - len(timestamps[1]),
        "updated": {
            "stable_utc_timestamps_per_server": len(timestamps[0]),
            "nested_contact_matches_exact": True,
            "inside_source_import_window": all(
                source in endpoint.import_windows
                for endpoint in (reference, candidate) for source, _ in OBJECTS.values()
            ),
            "normalized": "independent local write instants",
        },
        "intentional": [],
        "differences": differences,
    }



BOTH = 'sources:["DIFFERENTIAL","QUERY-LOOKUP"]'
LOW = 'sources:"QUERY-SECOND"'
FIELDS = '__typename rpslPk objectClass source'
OBJECT_CASES = [
    ('asn-first', 'asn:64496', 7),
    ('asn-list', 'asn:["64496","64497","64497"],recordLimit:128', 8),
    ('asn-empty', 'asn:[]', 0),
    ('asn-with-class', 'asn:64496,objectClass:["as-block"]', 1),
    ('asn-with-inverse', 'asn:64496,origin:"AS64496"', 4),
    ('exact-v4', 'ipExact:"192.0.2.0/24"', 2),
    ('covering-v4', 'ipLessSpecific:"192.0.2.1"', 4),
    ('nearest-tied', 'ipLessSpecificOneLevel:"192.0.2.0/25"', 2),
    ('nearest-host', 'ipLessSpecificOneLevel:"192.0.2.1"', 1),
    ('nearest-filtered', 'ipLessSpecificOneLevel:"192.0.2.1",origin:"AS64496"', 1),
    ('strict-descendants', 'ipMoreSpecific:"192.0.2.0/24"', 2),
    ('overlap', 'ipAny:"192.0.2.0/25"', 4),
    ('exact-v6', 'ipExact:"2001:db8::/32"', 2),
    ('covering-v6', 'ipLessSpecific:"2001:db8:100::1"', 3),
    ('nearest-v6', 'ipLessSpecificOneLevel:"2001:db8:100::/48"', 2),
    ('descendants-v6', 'ipMoreSpecific:"2001:db8::/32"', 1),
    ('overlap-v6', 'ipAny:"2001:db8:100::/48"', 3),
    ('overlap-and-asn', 'asn:64497,ipAny:"192.0.2.0/25"', 1),
    ('ip-with-origin-and-mnt', 'ipLessSpecific:"192.0.2.1",mntBy:"EXAMPLE-MNT",origin:"AS64496"', 1),
    ('ip-with-pk', 'rpslPk:"192.0.2.0/26AS64497",ipExact:"192.0.2.0/25"', 0),
    ('two-ip-filters', 'ipMoreSpecific:"192.0.2.0/24",ipLessSpecific:"192.0.2.0/25"', 1),
    ('zero-v4', 'ipMoreSpecific:"0.0.0.0/0"', 4),
    ('zero-v6', 'ipMoreSpecific:"::/0"', 3),
    ('text-asn', 'textSearch:"as64496"', 3),
    ('text-as-block', 'textSearch:"AS64497"', 1),
    ('text-asdot-disabled', 'textSearch:"AS0.64496"', 0),
    ('text-key', 'textSearch:"example-mnt"', 1),
    ('text-person', 'textSearch:"PersOn"', 1),
    ('text-role', 'textSearch:"Network Oper"', 1),
    ('text-contact-inverse', 'textSearch:"exAmple",mntBy:"EXAMPLE-MNT"', 2),
    ('text-not-partial-handle', 'textSearch:"OP1-"', 0),
    ('text-ip', 'textSearch:"192.0.2.1"', 4),
    ('text-prefix', 'textSearch:"2001:db8:100::/48"', 3),
    ('limit', 'recordLimit:128', 26),
    ('limited-exact', 'recordLimit:1,rpslPk:"NP1-EXAMPLE"', 1),
    ('null-limit-exact', 'recordLimit:null,rpslPk:"NP1-EXAMPLE"', 1),
    ('trace-off', 'sqlTrace:false,asn:64497', 1),
    ('valid', 'rpkiStatus:valid', 0),
    ('invalid', 'rpkiStatus:invalid', 0),
    ('unknown', 'rpkiStatus:not_found,asn:64496', 7),
    ('conjunctive-status', 'asn:64496,rpkiStatus:[not_found],scopeFilterStatus:in_scope,routePreferenceStatus:visible', 7),
    ('unresolved-handle', 'techC:"MISSING-EXAMPLE"', 1),
    ('weak-set-members', 'members:"AS64496"', 1),
]
SUPPRESSION_CASES = [
    ('ordinary', 'mntBy:"LOW-MNT"', 1),
    ('ordinary-exact', 'rpslPk:"198.51.100.0/24AS64508"', 0),
    ('preference', 'mntBy:"LOW-MNT",routePreferenceStatus:suppressed', 2),
    ('preference-exact', 'rpslPk:"198.51.100.0/24AS64508",routePreferenceStatus:suppressed', 1),
    ('preference-coverage', 'ipAny:"198.51.100.0/24",routePreferenceStatus:suppressed', 1),
    ('scope-as', 'asn:64510,scopeFilterStatus:out_scope_as', 2),
    ('scope-prefix', 'mntBy:"LOW-MNT",scopeFilterStatus:out_scope_prefix', 0),
    ('double-hidden', 'mntBy:"LOW-MNT",scopeFilterStatus:out_scope_prefix,routePreferenceStatus:suppressed', 1),
    ('partial-override', 'rpkiStatus:[not_found],mntBy:"LOW-MNT"', 1),
    ('all-selected', 'mntBy:"LOW-MNT",scopeFilterStatus:[in_scope,out_scope_as,out_scope_prefix],'
                     'routePreferenceStatus:[visible,suppressed],recordLimit:128', 6),
]
DENIAL_CASES = [
    'objectClass:"route"', 'rpkiStatus:not_found', 'routePreferenceStatus:suppressed',
    'scopeFilterStatus:out_scope_as', 'recordLimit:0', 'recordLimit:-1',
    'ipExact:"192.0.2.1/24"', 'ipMoreSpecific:"bad"',
]
ROOT_CASES = {
    'origin': '{asnPrefixes(sources:["DIFFERENTIAL","QUERY-LOOKUP"],asns:[64496,64497]){asn prefixes}}',
    'origin-v6': '{asnPrefixes(sources:"QUERY-LOOKUP",asns:64496,ipVersion:6){asn prefixes}}',
    'set-prefix': '{asSetPrefixes(setNames:"AS-ROOT",sources:"QUERY-LOOKUP",sqlTrace:false){rpslPk prefixes}}',
    'set-exclude': '{asSetPrefixes(setNames:"AS-ROOT",sources:"QUERY-LOOKUP",excludeSets:"AS-CHILD",ipVersion:4){rpslPk prefixes}}',
    'recursive': '{recursiveSetMembers(setNames:"AS-ROOT",sources:"QUERY-LOOKUP"){rpslPk members rootSource}}',
    'recursive-depth': '{recursiveSetMembers(setNames:"AS-ROOT",sources:"QUERY-LOOKUP",depth:1,excludeSets:"AS-CHILD",sqlTrace:false){rpslPk members rootSource}}',
    'policy-status': '{databaseStatus(sources:["QUERY-FIRST","QUERY-SECOND"]){source source_type scopefilterEnabled routePreference authoritative}}',
    'references': '{rpslObjects(sources:"QUERY-LOOKUP",rpslPk:"AS-ROOT"){... on RPSLAsSet{membersObjs{rpslPk members} techCObjs{... on RPSLRole{nicHdl techCObjs{__typename}}}}}}',
    'aliases': '{a:rpslObjects(sources:"QUERY-LOOKUP",ipExact:"192.0.2.0/25"){rpslPk} b:rpslObjects(sources:"QUERY-LOOKUP",asn:64497){rpslPk}}',
}


def canonical(value):
    # IRRd disables SQL ORDER BY here. Retain duplicates when comparing lists.
    if isinstance(value, list):
        return sorted((canonical(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    if isinstance(value, dict):
        return {key: canonical(item) for key, item in value.items()}
    return value


def objects(scope, args, fields=FIELDS):
    return '{rpslObjects(' + scope + ',' + args + '){' + fields + '}}'


def comparisons(reference, candidate):
    differences = []
    checks = {}
    endpoints = [reference, candidate]

    def check(name, document, count=None, variables=None):
        left, right = [canonical(endpoint.execute(document, variables)) for endpoint in endpoints]
        if count is not None and len(left['rpslObjects']) != count:
            raise AssertionError((name, 'unexpected pinned oracle cardinality', count, left))
        checks[name] = count if count is not None else 'values'
        if left != right:
            differences.append({'name': name, 'query': document, 'reference': left, 'candidate': right})

    for name, args, count in OBJECT_CASES:
        check(name, objects(BOTH, args), count)
    for name, args, count in SUPPRESSION_CASES:
        fields = FIELDS + ' ...on RPSLRoute{routePreferenceStatus} ...on RPSLRoute6{routePreferenceStatus}'
        check('suppression-' + name, objects(LOW, args, fields), count)
    for name, query in ROOT_CASES.items():
        check(name, query)
    check('variables', 'query Search($asn:[ASN!],$ip:IP,$scope:[ScopeFilterStatus!],$limit:Int){'
          'rpslObjects(sources:["DIFFERENTIAL","QUERY-LOOKUP"],asn:$asn,ipAny:$ip,'
          'scopeFilterStatus:$scope,recordLimit:$limit){rpslPk source}}', 1,
          {'asn': [64497], 'ip': '192.0.2.0/25', 'scope': ['in_scope'], 'limit': 1})
    for args in DENIAL_CASES:
        query = objects(BOTH, args)
        for endpoint in endpoints:
            reply = endpoint.request(query)
            if not reply.get('errors') or (reply.get('data') or {}).get('rpslObjects'):
                differences.append({'name': 'failed denial', 'query': query, 'reference': endpoint.reference})
        checks['reject-' + args] = 'denied'
    return {'checked': len(checks), 'cases': checks, 'differences': differences}


def pagination(reference, candidate):
    evidence = []
    for scope, args, page in [(BOTH, 'recordLimit:128', 5), (BOTH, 'ipAny:"192.0.2.0/25"', 2),
                              (LOW, 'mntBy:"LOW-MNT",routePreferenceStatus:suppressed', 1)]:
        complete = objects(scope, args)
        expected = reference.execute(complete)['rpslObjects']
        if not expected:
            raise AssertionError('missing paging fixture')
        collected = []
        pages = []
        for offset in range(0, len(expected) + page, page):
            predicates = '' if args == 'recordLimit:128' else args + ','
            query = objects(scope, predicates + f'recordLimit:{page},recordOffset:{offset}')
            chunk = candidate.execute(query)['rpslObjects']
            pages.append(len(chunk))
            collected.extend(chunk)
            if len(chunk) != min(page, max(0, len(expected) - offset)):
                raise AssertionError((query, 'unexpected page size'))
        if canonical(collected) != canonical(expected) or collected != candidate.execute(complete)['rpslObjects']:
            raise AssertionError((complete, 'paged order or membership changed'))
        evidence.append({'query': complete, 'rows': len(expected), 'page_sizes': pages})
    return evidence



def journal(reference, candidate):
    """Exercise both denied access and an explicitly authorized synthetic history."""
    fields = 'journal{__typename rpslPk source serialNrtm operation origin objectClass objectText timestamp}'
    denied = 0
    for source, pk in OBJECTS.values():
        query = objects('sources:' + json.dumps(source), 'rpslPk:' + json.dumps(pk), fields)
        left, right = reference.request(query), candidate.request(query)
        if (not any("Access to journal denied" in e["message"] for e in left.get('errors', []))
                or left['data']['rpslObjects'] != [{'journal': None}]):
            raise AssertionError(('unexpected upstream journal access', source, pk))
        if (right.get('data') is not None or not any(
                e.get("extensions", {}).get("code") == "RIRRD_JOURNAL_DENIED"
                for e in right.get('errors', []))):
            raise AssertionError(('unexpected candidate journal access', source, pk))
        denied += 1

    def history(endpoint, key):
        query = objects('sources:"AUTH-TEST"', 'rpslPk:' + json.dumps(key), fields)
        [row] = endpoint.execute(query)['rpslObjects']
        return row['journal']

    histories = []
    for endpoint in [reference, candidate]:
        if history(endpoint, "OWNER-MNT") != []:
            raise AssertionError('expected an empty restored maintainer history')
        entries = history(endpoint, "CT1-AUTH")
        if [e['serialNrtm'] for e in entries] != [1, 2]:
            raise AssertionError('use a fresh AUTH-TEST fixture with exactly two contact modifications')
        previous = None
        for entry, address in zip(entries, ["First Road", "Second Road"]):
            stamp = datetime.fromisoformat(entry.pop('timestamp'))
            if stamp.utcoffset() != timedelta(0) or (previous and stamp < previous):
                raise AssertionError('invalid journal timestamp order or timezone')
            previous = stamp
            attrs = text_attributes(entry['objectText'])
            if ['address', address] not in attrs or entry["operation"] != "add_or_update":
                raise AssertionError('unexpected contact history')
            if any(k == 'last-modified' for k, _ in attrs) != endpoint.reference:
                raise AssertionError('unexpected last-modified handling')
            entry['objectText'] = [item for item in attrs if item[0] != 'last-modified']
        histories.append(entries)
    if histories[0] != histories[1]:
        raise AssertionError('journal field differences')
    return {'denied_classes': denied, 'authorized_empty': 1, 'authorized_entries': 2, 'serials': [1, 2],
            'normalized': ['timestamp precision and wall time', 'IRRd-generated last-modified', 'attribute padding'],
            'denied_response': {'reference': 'journal null with error', 'candidate': 'data null with error'}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", default="http://127.0.0.1:8000")
    parser.add_argument("--candidate", default="http://127.0.0.1:9080")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--schema-only", action="store_true")
    args = parser.parse_args()
    reference = Endpoint(args.reference, reference=True)
    candidate = Endpoint(args.candidate)
    compare(reference, candidate, args.report, args.schema_only)


def compare(reference, candidate, report_file, schema_only=False, modifications=None):
    upstream, native = schema(reference), schema(candidate)
    if reference.version != "IRRd 4.5.6" or set(upstream["RPSLObject"]["possibleTypes"]) != set(OBJECTS):
        raise AssertionError("requires the pinned IRRd 4.5.6 oracle and complete fixture coverage")
    left, right = contract(upstream), contract(native)
    report = {
        "reference": reference.version,
        "types": len(upstream),
        "object_classes": len(OBJECTS),
        "fields": sum(len(info.get("fields", {})) for info in upstream.values()),
        "arguments": sum(len(info.get("args", {})) for info in upstream.values()),
        "missing": sorted(left.keys() - right.keys()),
        "changed": sorted(key for key in left.keys() & right.keys() if left[key] != right[key]),
        "extensions": sorted(right.keys() - left.keys()),
    }
    if not schema_only:
        report["objects"] = compare_objects(reference, candidate, upstream)
        if modifications is not None:
            report["objects"]["updated"]["verified_modifications"] = modifications
        report["queries"] = comparisons(reference, candidate)
        report["journal"] = journal(reference, candidate)
        report["pagination"] = pagination(reference, candidate)
    report["unexpected_difference_counts"] = {
        "missing": len(report["missing"]),
        "changed": len(report["changed"]),
        "objects": len(report.get("objects", {}).get("differences", [])),
        "queries": len(report.get("queries", {}).get("differences", [])),
    }
    report_file.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
    if any(report["unexpected_difference_counts"].values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
