###########################################################
#
# classes/vigiles.bbclass - Yocto CVE Scanner
#
# Copyright (C) 2019 Timesys Corporation
# Copyright (C) 2025 Lynx Software Technologies, Inc. All rights reserved.
#
# This source is released under the MIT License.
#
###########################################################

inherit tsmeta

require conf/vigiles.conf


addtask do_vigiles_pkg after do_packagedata before do_rm_work
do_vigiles_pkg[nostamp] = "1"
do_vigiles_pkg[rdeptask] += "do_packagedata"
do_vigiles_pkg[depends] += "${PN}:do_vigiles_patchmeta"

SPDX_ORG ??= "OpenEmbedded ()"
SPDX_SUPPLIER ??= "Organization: ${SPDX_ORG}"


def _get_patched(src_patches):
    #
    # This is originally from cve-check.bbclass; input/output adapted for our needs.

    import re

    patched_dict = dict()

    cve_match = re.compile("CVE:( CVE\-\d{4}\-\d+)+")

    # Matches last CVE-1234-211432 in the file name, also if written
    # with small letters. Not supporting multiple CVE id's in a single
    # file name.
    cve_file_name_match = re.compile(".*([Cc][Vv][Ee]\-\d{4}\-\d+)")

    for patch_base, patch_file in src_patches.items():
        found_cves = list()

        # Check patch file name for CVE ID
        fname_match = cve_file_name_match.search(patch_base)
        if fname_match:
            cve = fname_match.group(1).upper()
            found_cves.append(cve)

        with open(patch_file, "r", encoding="utf-8") as f:
            try:
                patch_text = f.read()
            except UnicodeDecodeError:
                bb.plain("Failed to read patch %s using UTF-8 encoding"
                        " trying with iso8859-1" %  patch_file)
                f.close()
                with open(patch_file, "r", encoding="iso8859-1") as f:
                    patch_text = f.read()

        # Search for one or more "CVE: " lines
        for match in cve_match.finditer(patch_text):
            # Get only the CVEs without the "CVE: " tag
            cves = patch_text[match.start()+5:match.end()]
            for cve in cves.split():
                found_cves.append(cve)

        for cve in found_cves:
            entry = patched_dict.get(cve, list())
            if patch_base not in entry:
                entry.append(patch_base)
            patched_dict.update({cve: entry})

    return { key: sorted(patched_dict[key]) for key in sorted(patched_dict.keys()) }

def get_cpe_ids(cve_product, version):
    """
    Get list of CPE identifiers for the given product and version
    """
    import re

    version = version.split("+git")[0]
    match = re.match(r"^(.*?)[~-]([a-zA-Z].*)$", version)
    if match:
        version = match.group(1)
        update = match.group(2)
    else:
        update = "*"

    cpe_ids = []
    for product in cve_product.split():
        # CVE_PRODUCT in recipes may include vendor information for CPE identifiers.
        # If not, use wildcard for vendor.
        if ":" in product:
            vendor, product = product.split(":", 1)
        else:
            vendor = "*"

        cpe_id = f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"
        if validate_cpe_ids(cpe_id):
            cpe_ids.append(cpe_id)
        else:
            bb.plain(f"For package {cve_product}, could not generate CPE ID.")

    return cpe_ids

def validate_cpe_ids(cpe_id):
    """
    Validates a CPE 2.3 string using regex.
    Returns True if valid, else False.
    """
    import re
    return bool(re.search(
        r"^cpe:2\.3:[aho](?::(?:[a-zA-Z0-9!\"#$%&'()*+,\\\-_.\/;<=>?@\[\]^`{|}%\+]|\\:)+){10}$",
        cpe_id
    ))

def vigiles_get_build_dependencies(d):
    taskdepdata = d.getVar("BB_TASKDEPDATA")
    current_pn = d.getVar("PN")
    task_name = "do_collect_build_deps"
    dep_dict = {
        'pn': current_pn,
        'deps': sorted(set([
            dep[0] for dep in taskdepdata.values()
            if dep[0] != current_pn and dep[1] == task_name 
            ]))
        }

    tsmeta_write_dict(d, "build_deps", dep_dict)

vigiles_get_build_dependencies[vardepsexclude] += "BB_TASKDEPDATA"

python do_collect_build_deps() {
    vigiles_get_build_dependencies(d)
    vigiles_collect_pkg_info(d)
}

addtask do_collect_build_deps after do_package do_packagedata before do_populate_sdk do_build do_rm_work
do_collect_build_deps[nostamp] = "1"
do_collect_build_deps[deptask] = "do_collect_build_deps"

def vigiles_collect_package_providers(d):
    import oe.packagedata
    providers = {}

    taskdepdata = d.getVar("BB_TASKDEPDATA", False)
    deps = sorted(set(
        dep[0] for dep in taskdepdata.values() if dep[0] != d.getVar("PN")
    ))
    deps.append(d.getVar("PN"))

    for dep_pn in deps:
        recipe_data = oe.packagedata.read_pkgdata(dep_pn, d)
        for pkg in recipe_data.get("PACKAGES", "").split():
            pkg_data = oe.packagedata.read_subpkgdata_dict(pkg, d)
            rprovides = set(n for n, _ in bb.utils.explode_dep_versions2(pkg_data.get("RPROVIDES", "")).items())
            rprovides.add(pkg)

            for r in rprovides:
                providers[r] = pkg

    return providers

vigiles_collect_package_providers[vardepsexclude] += "BB_TASKDEPDATA"


def parse_rdeps(pkg, rdep_dict):
    def _split_ver(s):
        ver = s.split('(', 1)[-1].split(')', 1)[0].strip()
        return ver if ver != s else ''

    rdeps = rdep_dict.get(pkg, {}).get("rdepends", [])
    out = {}
    if len(rdeps) > 1:
        for r in rdeps[1:]:
            dep_pkg = r.split()[0]
            out[dep_pkg] = _split_ver(r)
    return out

python do_collect_runtime_deps() {
    is_native = bb.data.inherits_class("native", d) or bb.data.inherits_class("cross", d)
    providers = vigiles_collect_package_providers(d)
    pn = d.getVar("PN")
    if not is_native:
        bb.build.exec_func("read_subpackage_metadata", d)
        for package in d.getVar("PACKAGES").split():
            localdata = bb.data.createCopy(d)
            pkg_name = d.getVar("PKG:%s" % package) or package
            localdata.setVar("PKG", pkg_name)
            localdata.setVar('OVERRIDES', d.getVar("OVERRIDES", False) + ":" + package)
            
            deps = bb.utils.explode_dep_versions2(localdata.getVar("RDEPENDS") or "")
            rdeps = set()  
            for dep, _ in deps.items():
                if dep in rdeps:
                    continue

                if dep not in providers:
                    continue

                dep = providers[dep]

                if not oe.packagedata.packaged(dep, d):
                    continue

                dep_pkg_data = oe.packagedata.read_subpkgdata_dict(dep, d)
                dep_pkg = dep_pkg_data["PKG"]
                rdeps.add(dep_pkg)

            dep_dict = {
                'pn': pn,
                'deps': list(rdeps)
                }

            tsmeta_write_dictname(localdata, "runtime_deps", pkg_name, dep_dict)
}

addtask do_collect_runtime_deps after do_collect_build_deps before do_build do_rm_work

do_collect_runtime_deps[rdeptask] = "do_collect_build_deps"
do_rootfs[recrdeptask] += "do_collect_build_deps do_collect_runtime_deps"
do_populate_sdk[recrdeptask] += "do_collect_build_deps do_collect_runtime_deps"


def get_package_checksum(d):
    from bb.fetch2 import CHECKSUM_LIST

    allowed_checksums = ("SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "MD2", "MD4", "MD5", "MD6")
    checksums = []

    for src_uri in d.getVar('SRC_URI').split():
        fetch_data = bb.fetch2.FetchData(src_uri, d)
        if fetch_data.localpath and fetch_data.method.supports_checksum(fetch_data):
            for checksum_id in CHECKSUM_LIST:
                if checksum_id.upper() not in allowed_checksums:
                    continue

                checksum = getattr(fetch_data, "%s_expected" % checksum_id)
                if checksum is None:
                    continue

                checksums.append({
                    "algorithm": checksum_id.upper(),
                    "checksum_value": checksum
                })
    
    return checksums

python do_vigiles_patchmeta() {
    import json
    import oe.recipeutils
    import os

    src_patches_raw = oe.recipeutils.get_recipe_patches(d)
    src_patches = { os.path.basename(p) : p for p in src_patches_raw }

    patched_cves = _get_patched(src_patches)

    patch_meta = {
        "src_patches": src_patches,
        "patched_cves": patched_cves
    }

    workdir = d.getVar("VIGILES_PATCHMETA_DIR")
    os.makedirs(workdir, exist_ok=True)

    outfile = os.path.join(workdir, "vigiles-patches.json")

    with open(outfile, "w") as f:
        bb.debug(2, "Writing patchmeta to: %s" % outfile)
        f.write(json.dumps(patch_meta, indent=2))
}

addtask vigiles_patchmeta after do_patch before do_compile

SSTATETASKS += "do_vigiles_patchmeta"

do_vigiles_patchmeta[dirs] = "${VIGILES_PATCHMETA_DIR}"
do_vigiles_patchmeta[vardeps] += "SRC_URI"
do_vigiles_patchmeta[sstate-inputdirs] = "${VIGILES_PATCHMETA_DIR}"
do_vigiles_patchmeta[sstate-outputdirs] = "${VIGILES_PATCHMETA_DEPLOY}"
do_vigiles_patchmeta[cleandirs] = "${VIGILES_PATCHMETA_DIR}"

python do_vigiles_patchmeta_setscene () {
    sstate_setscene(d)
}
addtask do_vigiles_patchmeta_setscene


def get_package_annotations(d):
    from datetime import datetime, timezone

    def add_annotation(comment):
        tool_name = d.getVar("VIGILES_SPDX_TOOL_NAME")
        tool_version = d.getVar("VIGILES_TOOL_VERSION")

        annotation = {}
        annotation["annotationDate"] = datetime.now(timezone.utc).isoformat()
        annotation["annotationType"] = "OTHER"
        annotation["comment"] = comment
        
        if tool_name and tool_version:
            annotation["annotator"] = "Tool: %s - %s" % (tool_name, tool_version)
        
        return annotation

    annotations = []

    if bb.data.inherits_class("native", d) or bb.data.inherits_class("cross", d):
        annotation = add_annotation("isNative")
        annotations.append(annotation)

    if d.getVar("SPDX_CUSTOM_ANNOTATION_VARS"):
        for var in d.getVar('SPDX_CUSTOM_ANNOTATION_VARS').split():
            annotation = add_annotation(var + "=" + d.getVar(var))
            annotations.append(annotation)
    return annotations


python () {
    from oe.cve_check import extend_cve_status

    # Expand CVE_STATUS_GROUPS into CVE_STATUS
    extend_cve_status(d)
}


def update_vuln_info(d, cve, cve_status={}, pkg_name=None, pkg_version=None, source="Recipe", patches=None, external=False):
    from tsmeta.util import get_vuln_status, get_vuln_justification, get_vuln_description, get_yocto_status_detail

    vuln_data = {"id": cve}
    if not external:
        vuln_data = tsmeta_read_dictname(d, "vulnerabilities", cve) or vuln_data

    vuln_data.setdefault("properties", [])

    # Add CVE_status
    vuln_data["analysis"] = {
        "state": get_vuln_status(cve_status),
        "justification": get_vuln_justification(cve_status),
        "detail": get_vuln_description(cve_status)
    }

    yocto_status_detail = get_yocto_status_detail(cve_status)

    # Add yocto_status_detail
    if yocto_status_detail and source == "Recipe":
        vuln_data["properties"] = [
            prop for prop in vuln_data["properties"]
            if prop.get("name") != "yocto_status_detail"
        ]
        vuln_data["properties"].append({
            "name": "yocto_status_detail",
            "value": yocto_status_detail
        })

    # Add patch information
    if patches:
        vuln_data["analysis"]["state"] = "resolved_with_pedigree"
        vuln_data["properties"] = [
            prop for prop in vuln_data["properties"]
            if not (
                prop.get("name") == "patches"
                and prop.get("value") == ", ".join(patches)  # Avoid duplicate patch info if already exists
            )
        ]
        vuln_data["properties"].append({
            "name": "patches",
            "value": ", ".join(patches)
        })

    # Add Source
    vuln_data["source"] = dict(name=source)

    # Add affected products
    if pkg_name:
        status = (
            "unaffected"
            if vuln_data["analysis"]["state"] in ["not_affected", "false_positive"]
            else "affected"
        )
        version = {
            "status": status,
            "version": pkg_version
        }
        affects = vuln_data.get("affects")
        if not isinstance(affects, list):
            affects = []
            vuln_data["affects"] = affects

        product_dict = next(
            (pd for pd in affects if pd.get("product") == pkg_name),
            None
        )
        if product_dict is None:
            product_dict = {
                "product": pkg_name,
                "versions": []
            }
            affects.append(product_dict)

        versions = product_dict.get("versions")
        if not isinstance(versions, list):
            versions = []
            product_dict["versions"] = versions

        if version not in versions:
            versions.append(version)

    if not external:
        tsmeta_write_dictname(d, "vulnerabilities", cve, vuln_data)
    return vuln_data


def vigiles_collect_vulnerability_info(d, pkg_name, pkg_version, patched_cves=None):
    from oe.cve_check import decode_cve_status

    try:
        from oe.cve_check import has_cve_product_match
    except ImportError:
        has_cve_product_match = None

    # cves declared using CVE_STATUS var
    for cve in (d.getVarFlags("CVE_STATUS") or {}):
        status_info = decode_cve_status(d, cve)
        cve_status = {}

        if isinstance(status_info, tuple):  # nanbield and scarthgap
            cve_status["decoded_status"] = status_info[0]
            cve_status["detail"] = status_info[1]
            cve_status["description"] = status_info[2]
        elif isinstance(status_info, dict):     # styhead and later
            if (
                has_cve_product_match
                and not has_cve_product_match(status_info, d.getVar("CVE_PRODUCT") or "")
            ):
                continue

            cve_status["decoded_status"] = status_info.get("mapping")
            cve_status["detail"] = status_info.get("detail")
            cve_status["description"] = status_info.get("description")
        else:
            bb.warn("Invalid return type %s for decode_cve_status" % type(status_info))
            continue
        update_vuln_info(d, cve, cve_status, pkg_name, pkg_version)

    # cves derived from patches
    if patched_cves:
        for cve, patches in patched_cves.items():
            cve_status = {
                "decoded_status": "Patched",
                "detail": "fix-file-included",
                "description": f"Fixed by Patches: {patches}"
            }
            update_vuln_info(d, cve, cve_status, pkg_name, pkg_version, source="Patch", patches=patches)


def vigiles_collect_pkg_info(d):
    import json
    
    pn = d.getVar('PN')
    bpn = d.getVar('BPN')

    bb.build.exec_func("do_tsmeta_pkgvars", d)

    pn_vars = [
        'pn',
        'pv'
    ]
    src_vars = [
        'cve_product',
        'cve_version',
        'layer',
        'license',
        'recipe',
        'sources',
        'srcrev',
        'patched_cves',
        'summary',
        'homepage',
        'src_uri',
        'pkg_cpe_id',
        'release_date',
        'end_of_life',
        'level_of_support'
    ]
    pn_dict = tsmeta_read_dictname_vars(d, 'pn', pn, pn_vars)
    manifest = tsmeta_read_dictname_vars(d, 'src', pn, src_vars)
    manifest['name'] = pn_dict['pn']
    manifest['version'] = manifest.get('cve_version', pn_dict['pv'])
    # Add cpe_id for each package in manifest to support spdx format
    manifest['cpe_id'] = manifest.get('pkg_cpe_id') or get_cpe_ids(manifest['cve_product'], manifest['cve_version'])
    manifest.pop('pkg_cpe_id')

    # Clean up cve_version by removing leading '-' or '~' if present
    import re
    cve_version = manifest['cve_version']
    match = re.match(r"^(.*?)[~-]([a-zA-Z].*)$", cve_version)
    if match:
        manifest['cve_version'] = match.group(1) + match.group(2)

    # Add download location in manifest json
    src_uri_list = manifest.pop('src_uri')
    for src_uri in src_uri_list:
        if not src_uri.startswith("file://"):
            manifest['download_location'] = src_uri
            break
    else:
        manifest['download_location'] = "UNKNOWN"

    sources = manifest.pop('sources')
    patch_meta = tsmeta_get_vigiles_patchmeta(d)
    src_patches = patch_meta.get("src_patches", {})
    patches = list(src_patches.keys())
    patched_dict = patch_meta.get("patched_cves", {})
    if patches and patch_meta.get("_vigiles_patchmeta_fallback"):
        patched_dict = _get_patched(src_patches)

    vigiles_collect_vulnerability_info(
        d,
        pkg_name=manifest['name'],
        pkg_version=manifest['cve_version'],
        patched_cves=patched_dict
    )

    if patches:
        manifest['patches'] = sorted(patches)
    if len(patched_dict):
        manifest['patched_cves'] = patched_dict

    if not len(manifest['srcrev']):
        manifest.pop('srcrev')
    if not len(manifest['patched_cves']):
        manifest.pop('patched_cves')
    if not manifest['release_date']:
        manifest.pop('release_date')
    if not manifest['end_of_life']:
        manifest.pop('end_of_life')
    if not manifest['level_of_support']:
        manifest.pop('level_of_support')

    manifest['checksums'] = get_package_checksum(d)
    manifest['annotations'] = get_package_annotations(d)

    tsmeta_write_dict(d, "cve", manifest)


python do_vigiles_pkg() {
    vigiles_collect_pkg_info(d)
}


def vigiles_get_build_dict(d):
    dict_in = dict (
            distro = dict (
                name = d.getVar('DISTRO'),
                vars = [ 'title', 'name', 'version', 'codename' ]
            ),
            image = dict (
                name = d.getVar('IMAGE_BASENAME'),
                vars = [ 'basename', 'link_name', 'name', 'pkgtype' ],
            ),
            machine = dict (
                name = d.getVar('MACHINE'),
                vars = [ 'title', 'arch' ],
            ),
            layers = dict (
                name = "layers",
                )
        )

    dict_out = { dict_name: tsmeta_get_dict(d, dict_name, dict_spec)
        for dict_name, dict_spec in dict_in.items() }

    return dict_out

def _get_imgdir(d_path, d_name):
    return os.path.join(d_path, d_name)

def _get_vout_path(d_path, f_name, max_len, tstamp, suffix):
    f_name = f_name [:max_len - len(suffix) - len(tstamp) - 2]
    f_name = f_name + "-" + tstamp + suffix
    return os.path.join(d_path, f_name)

def _get_vlink(d_path, f_name, max_len, suffix):
    f_name = f_name[:max_len - len(suffix) - 1] + suffix
    return os.path.join(d_path, f_name)

def vigiles_write_manifest(d, tdw_tag, dict_out):
    import json

    v_dir = d.getVar('VIGILES_DIR')
    m_max_len = int(d.getVar('VIGILES_MANIFEST_NAME_MAX_LENGTH'))
    v_tstamp = d.getVar('VIGILES_TIMESTAMP')

    # truncate manifest name to acceptable configured length
    _name = d.getVar('VIGILES_MANIFEST_NAME')[:m_max_len]
    _imgdirname = d.getVar('VIGILES_MANIFEST_NAME')[:m_max_len - 1]

    v_imgdir = _get_imgdir(v_dir, _imgdirname)
    bb.note("Creating Vigiles Image Directory at %s" % v_imgdir)
    bb.utils.mkdirhier(v_imgdir)

    f_path = _get_vout_path(v_imgdir, _name, m_max_len, v_tstamp, d.getVar('VIGILES_MANIFEST_SUFFIX'))
    with open(f_path, "w") as f_out:
        json.dump(dict_out, f_out, sort_keys=True, separators=(",", ":"))

    l_path = _get_vlink(v_dir, _name, m_max_len, d.getVar('VIGILES_MANIFEST_SUFFIX'))

    if os.path.lexists(l_path):
        os.remove(l_path)

    if os.path.exists(f_path):
        os.symlink(os.path.relpath(f_path, os.path.dirname(l_path)), l_path)


##
# We always want to include the kernel, bootlaoder and libc, which aren't
# always picked up through the recursive RDEPENDS for the image (e.g. if there's
# no package installed on the rootfs for the kernel or bootlaoder).
#
# Also see below for the manual dependencies added for do_vigiles_image() of
# their respective do_vigiles_pkg() tasks.
##
VIGILES_PREFERRED_BACKFILL = "\
    virtual/libc \
"

VIGILES_BACKFILL := "${@' '.join( \
    [ d.getVar('PREFERRED_PROVIDER_%s' % virt, True) or '' \
        for virt in d.getVar('VIGILES_PREFERRED_BACKFILL', True).split() ] \
)}"

VIGILES_BACKFILL += "${VIGILES_EXTRA_BACKFILL}"

##
#   Additional packages can be included in the manifest by setting
#    'VIGILES_EXTRA_PACKAGES' in local.conf, which is expected to be a list of
#    .csv files in the form of:
#       <product>, <version>, [<license>]
##
def _get_extra_packages(d):
    import csv
    import json
    from collections import defaultdict

    vgls_extra = d.getVar('VIGILES_EXTRA_PACKAGES') or ''
    extra_files = oe.utils.squashspaces(vgls_extra).split(' ')
    if not extra_files:
        bb.debug(2, "Vigiles: No Extra Packages.")
        return {}

    bb.debug(1, "Importing Extra Packages from %s" % extra_files)

    additional = {
        'additional_licenses': defaultdict(str),
        'additional_packages': defaultdict(dict),
        'additional_packages_info': defaultdict(dict)
    }

    extra_rows = []
    for extra_csv in extra_files:
        if not os.path.exists(extra_csv):
            print("Skipping Non-Existent Extras File: %s" % extra_csv)
            continue
        try:
            with open(extra_csv) as csv_in:
                reader = csv.reader(csv_in)
                for row in reader:
                    if not len(row):
                        continue
                    if row[0].startswith('#'):
                        continue

                    pkg = row[0].strip()
                    if len(row) > 1:
                        ver = row[1].strip()
                    else:
                        ver = ''
                    if len(row) > 2:
                        license = row[2].strip()
                    else:
                        license = 'unknown'
                    release_date = row[3].strip() if len(row) > 3 else ''
                    end_of_life = row[4].strip() if len(row) > 4 else ''
                    level_of_support = row[5].strip() if len(row) > 5 else ''

                    extra_rows.append([pkg, ver, license, release_date, end_of_life, level_of_support])
        except Exception as e:
            bb.warn("Vigiles Extras File: %s" % e)
            return {}

    if not extra_rows:
        return {}

    # Skip CSV header if present
    header = extra_rows[0]
    if header[0].lower() == "product":
        extra_rows = extra_rows[1:]

    include_closed_license = bb.utils.to_boolean(d.getVar(
        "VIGILES_INCLUDE_CLOSED_LICENSES"
    ))

    for row in extra_rows:
        pkg = row[0].replace(' ', '-')
        ver = row[1].replace(' ', '.')
        license = row[2]
        release_date = row[3]
        end_of_life = row[4]
        level_of_support = row[5]

        if not include_closed_license and license == "CLOSED":
            continue

        license_key = pkg + ver

        bb.debug(1, "Extra Package: %s, Version: %s, License: %s = %s" %
                 (pkg, ver, license_key, license))

        pkg_vers = set(additional['additional_packages'].get(pkg, []))
        pkg_vers.add(ver)

        additional['additional_packages'][pkg] = sorted(list(pkg_vers))
        additional['additional_licenses'][license_key] = license

        # Update lifecycle info dictionary if any value exists
        lifecycle = {}
        if release_date:
            lifecycle['release_date'] = release_date
        if end_of_life:
            lifecycle['end_of_life'] = end_of_life
        if level_of_support:
            los_value =_get_valid_los(level_of_support)
            if los_value:
                lifecycle["level_of_support"] = los_value
            else:
                bb.warn(
                    "Invalid level_of_support '%s' for additional package '%s'. Refer to the README for valid values."
                    % (level_of_support, pkg)
                )

        if lifecycle:
            key = pkg + ver if ver else pkg
            additional['additional_packages_info'][key] = lifecycle

    if not additional['additional_packages_info']:
        additional.pop('additional_packages_info',None)

    return additional


##
#   Packages can be excluded from the manifest by setting
#    'VIGILES_EXCLUDE' in local.conf, which is expected to be a list of
#    .csv files in the format of
#       <product>
##
def _filter_excluded_packages(d, vgls_pkgs):
    import csv

    vgls_excld_files = d.getVar('VIGILES_EXCLUDE') or ''
    excld_files = oe.utils.squashspaces(vgls_excld_files).split(' ')
    if not excld_files:
        return {}

    excld_pkgs = set()

    for excld_csv in excld_files:
        if not os.path.exists(excld_csv):
            bb.note("Vigiles: Skipping Non-Existent exclude-package File: %s" % excld_csv)
            continue
        bb.debug(1, "Vigiles: Importing Excluded Packages from %s" % excld_files)
        try:
            with open(excld_csv) as csv_in:
                reader = csv.reader(csv_in)
                for row in reader:
                    if not len(row):
                        continue
                    if row[0].startswith('#'):
                        continue

                    pkg = row[0].strip().lower()
                    excld_pkgs.add(pkg.replace(' ', '-'))
        except Exception as e:
            bb.warn("Vigiles: exclude-packages: %s" % e)
            return {}

    bb.debug(2, "Vigiles: Requested packages to exclude: %s" % list(excld_pkgs))

    pkg_matches = []
    for pkg_key, pkg_info in vgls_pkgs.items():
        if pkg_info['name'] in excld_pkgs:
            pkg_matches.append(pkg_key)

        dependencies = pkg_info.get('dependencies', {})
        for dependency_type in ('build', 'runtime'):
            if dependency_type in dependencies:
                dependencies[dependency_type] = [
                    dep for dep in dependencies[dependency_type]
                    if dep not in excld_pkgs
                ]

    for pkg_key in pkg_matches:
        vgls_pkgs.pop(pkg_key)

    bb.debug(1, "Vigiles: Excluding Packages: %s" % sorted(pkg_matches))

def _get_packages(d, pn_list):
    indict = tsmeta_read_dictdir(d, "cve")
    include_closed_license = bb.utils.to_boolean(d.getVar('VIGILES_INCLUDE_CLOSED_LICENSES'))
    dict_out = {}
    for pn in pn_list:
        if pn in indict.keys():
            if not include_closed_license and indict.get(pn, {}).get("license", "").lower() == "closed":
                continue
            dict_out[pn] = indict.get(pn, {})
            dict_out[pn]["component_type"] = ["component"]
    return dict_out


def _get_vulnerabilities(d, pn_list):
    import csv
    import os
    from tsmeta.util import validate_vuln_id

    vulnerabilities = []
    pn_set = set(pn_list)
    cve_dict_base = tsmeta_read_dictdir(d, "vulnerabilities")
    for cve_dict in cve_dict_base.values():
        if any(prod_dict.get("product") in pn_set for prod_dict in cve_dict.get("affects", [])):
            vulnerabilities.append(cve_dict)

    # Add cves from global whitelist
    external_whitelists = set(
        oe.utils.squashspaces(d.getVar('VIGILES_WHITELIST') or "").split()
    )

    csv_headers = ["cve_id", "package", "version", "description"]
    default_description = "Vulnerability included from user's external not affected list"

    for external_vuln in external_whitelists:
        external_vuln = external_vuln.strip()
        if os.path.exists(external_vuln):
            with open(external_vuln, "r") as f:
                reader = csv.reader(f)
                for row in reader:
                    if not len(row):
                        continue

                    if row[0].strip().lower() in ["cve_id", "cve-id"]: # header
                        continue

                    padded_row = row + [None] * (len(csv_headers) - len(row))
                    row_dict=dict(zip(csv_headers, padded_row))
                    if not validate_vuln_id(row_dict["cve_id"]):
                        continue

                    cve_status = {
                        "decoded_status": "Ignored",
                        "detail": "ignored",
                        "description": row_dict["description"] or default_description
                    }
                    vuln_dict = update_vuln_info(
                        d,
                        row_dict["cve_id"],
                        cve_status,
                        row_dict["package"],
                        row_dict["version"],
                        source="External Whitelist",
                        external=True
                    )
                    vulnerabilities.append(vuln_dict)
        elif validate_vuln_id(external_vuln):
            # For Backward compatibility check if the value corresponds to a vuln id
            cve_status = {
                "decoded_status": "Ignored",
                "detail": "ignored",
                "description": default_description
            }

            vuln_dict = update_vuln_info(
                d,
                external_vuln,
                cve_status,
                source="External Whitelist",
                external=True
            )
            vulnerabilities.append(vuln_dict)
            bb.warn("Adding CVEs directly to VIGILES_WHITELIST as a plain string is deprecated and will be removed in a future release. Please refer to the README.md at https://github.com/TimesysGit/meta-timesys for the recommended usage.")
        else:
            bb.warn("Invalid path for whitelist cves: %s" % external_vuln)

    return vulnerabilities


def vigiles_image_collect(d):
    from datetime import datetime, timezone

    def get_dep_pns(pn, deps, dep_reference):
        dep_pns = set()
        for dep in deps:
            dep_pn = dep_reference.get(dep, {}).get("pn", "")
            if dep_pn and dep_pn != pn:
                dep_pns.add(dep_pn)
        return list(dep_pns)

    def add_dependencies(dict_out):
        from collections import deque, defaultdict

        def get_pkgs(src):
            all_pkgs = src.get("deps", [])
            if bb.utils.to_boolean(d.getVar('VIGILES_SBOM_ROOTFS_MANIFEST_ONLY')):
                return [p for p in all_pkgs if p in rootfs_pkg_set]
            return all_pkgs

        dependency_only_comment = {
            "build": "Dependency Only; This component was identified as a build dependency by Vigiles",
            "runtime": "Dependency Only; This component was identified as a runtime dependency by Vigiles",
            "build&runtime": "Dependency Only; This component was identified as a build and runtime dependency by Vigiles",
        }

        packages = dict_out['packages']
        deps = defaultdict(lambda : {"build": set(), "runtime": set()})
        rootfs_pkg_set = set(packages.keys())
        queue = deque(rootfs_pkg_set)
        parsed_keys = set()
        build_deps = set()
        runtime_deps = set()
        build_dep_ref = tsmeta_read_dictdir(d, "build_deps")
        runtime_dep_ref = tsmeta_read_dictdir(d, "runtime_deps")

        while queue:
            key = queue.popleft()
            if key in parsed_keys:
                continue

            parsed_keys.add(key)

            bdep_dict = build_dep_ref.get(key, {})
            rdep_dict = runtime_dep_ref.get(key, {})

            bdeps = get_pkgs(bdep_dict)
            rdeps = get_pkgs(rdep_dict)

            key_pn = bdep_dict.get("pn", rdep_dict.get("pn")) or key

            # Collect PN's of the package to avoid multiple packages with same cve_product
            bdep_pns = get_dep_pns(key_pn, bdeps, build_dep_ref)
            rdep_pns = get_dep_pns(key_pn, rdeps, runtime_dep_ref)

            deps[key_pn]["build"].update(bdep_pns)
            deps[key_pn]["runtime"].update(rdep_pns)

            for dep in bdeps + rdeps:
                if dep not in parsed_keys:
                    queue.append(dep)

            build_deps.update(bdep_pns)
            runtime_deps.update(rdep_pns)

        build_and_runtime = build_deps & runtime_deps
        build_only = build_deps - runtime_deps
        runtime_only = runtime_deps - build_deps
        
        for pkg, dep_info in deps.items():
            if not packages.get(pkg):
                pkg_info = tsmeta_read_dictname(d, 'cve', pkg)
                packages[pkg] = pkg_info
            
            if "dependencies" not in packages[pkg]:
                packages[pkg]["dependencies"] = {"build": [], "runtime": []}
            
            packages[pkg]["dependencies"]["build"] = sorted(list(dep_info["build"]))
            packages[pkg]["dependencies"]["runtime"] = sorted(list(dep_info["runtime"]))
            packages[pkg]["package_supplier"] = d.getVar('SPDX_SUPPLIER')
            component_type = packages[pkg].get("component_type", [])
            if not component_type:
                packages[pkg]["component_type"] = []

            if pkg in build_and_runtime:
                packages[pkg]["component_type"].extend(["build", "runtime"])
                if not component_type:
                    packages[pkg]["comment"] = dependency_only_comment["build&runtime"]
            elif pkg in build_only:
                packages[pkg]["component_type"].append("build")
                if not component_type:
                    packages[pkg]["comment"] = dependency_only_comment["build"]
            elif pkg in runtime_only:
                packages[pkg]["component_type"].append("runtime")
                if not component_type:
                    packages[pkg]["comment"] = dependency_only_comment["runtime"]

            packages[pkg]["component_type"].sort()

    def set_package_field_defaults(manifest):
        for pkg, pkg_dict in manifest.get("packages", {}).items():
            if not pkg_dict.get("version", ""):
                pkg_dict["version"] = "unset"
            if not pkg_dict.get("cve_version", ""):
                pkg_dict["cve_version"] = pkg_dict["version"]
            if not pkg_dict.get("name", ""):
                pkg_dict["name"] = pkg
            if not pkg_dict.get("cve_product", ""):
                pkg_dict["cve_product"] = pkg
            if not pkg_dict.get("license", ""):
                pkg_dict["license"] = "unknown"
            if not pkg_dict.get("checksums", ""):
                pkg_dict["checksums"] = []
        return manifest

    sys_dict = vigiles_get_build_dict(d)

    backfill_list = d.getVar('VIGILES_BACKFILL', True).split()

    boot_pn = d.getVar('VIGILES_UBOOT_PN') or \
        d.getVar('PREFERRED_PROVIDER_virtual/bootloader') or ''
    if boot_pn:
        backfill_list.append(boot_pn)

    kernel_pn = d.getVar('VIGILES_KERNEL_PN') or \
        d.getVar('PREFERRED_PROVIDER_virtual/kernel') or ''
    if kernel_pn:
        backfill_list.append(kernel_pn)

    if "tegra" in sys_dict.get('layers', {}).keys():
        secure_os = d.getVar('PREFERRED_PROVIDER_virtual/secure-os') or ''
        if secure_os:
            backfill_list.append(secure_os)
            pn_dict = tsmeta_read_dictname(d, "pn", secure_os)
            deps = pn_dict.get("depends", [])

            for dep in deps:
                if dep.startswith("virtual") or "native" in dep or "cross" in dep:
                    continue
                backfill_list.append(dep)

    initramfs_image = d.getVar('INITRAMFS_IMAGE', True)
    if initramfs_image:
        backfill_list.append(initramfs_image)
    rdep_list = tsmeta_pn_list(d)

    # This list() cast will remove duplicates if the backfill packages are
    # already present
    pn_list = list(sorted(backfill_list + rdep_list))


    # truncate manifest_name to acceptable configured length
    _name = d.getVar('VIGILES_MANIFEST_NAME')[:int(d.getVar('VIGILES_MANIFEST_NAME_MAX_LENGTH'))]

    dict_out = dict(
            date             = datetime.now(timezone.utc).isoformat(),
            distro           = _get_distro_name(d, sys_dict),
            distro_version   = _get_distro_version(d, sys_dict),
            image            = sys_dict["image"]["basename"],
            layers           = sys_dict["layers"],
            machine          = sys_dict["machine"]["title"],
            manifest_version = d.getVar('VIGILES_MANIFEST_VERSION'),
            manifest_name    = _name,
            packages         = _get_packages(d, pn_list)
        )
    add_dependencies(dict_out)

    dict_out.update(_get_extra_packages(d))
    _filter_excluded_packages(d, dict_out['packages'])
    
    # Add default package fields
    dict_out = set_package_field_defaults(dict_out)
    dict_out["vulnerabilities"] = _get_vulnerabilities(
        d,
        dict_out["packages"].keys()
    )

    root_component = {
        'name': d.getVar('PN'),
        'version': d.getVar('PV'),
        'package_supplier': d.getVar('SPDX_SUPPLIER'),
    }
    image_license = d.getVar('LICENSE')

    if image_license:
        root_component['license'] = image_license

    dict_out['root_component'] = root_component

    return dict_out

def _get_distro_name(d, sys_dict):
    """
    Return the distro codename, falling back to the core layer series.
    """
    distro_codename = sys_dict["distro"]["codename"]
    if distro_codename and not distro_codename.startswith("nodistro"):
        return distro_codename

    return _get_yocto_release_codename(d) or distro_codename

def _get_distro_version(d, sys_dict):
    """
    Return the distro version, falling back to the tagged core layer version.
    """
    distro_version = sys_dict["distro"]["version"]
    if distro_version and not distro_version.startswith("nodistro"):
        return distro_version
    
    return _get_yocto_release_version(d) or distro_version

def _get_yocto_release_version(d):
    """
    Parse the Yocto release version from the latest tag in COREBASE.
    """
    import subprocess

    core_layer_path = d.getVar('COREBASE')

    try:
        raw_version = subprocess.check_output(
            ["git", "describe", "--tags", "--abbrev=0"],
            cwd=core_layer_path
        ).decode().strip().split("-")
        
        if len(raw_version) >= 2:
            return raw_version[1]
    except:
        return None

def _get_yocto_release_codename(d):
    """
    Return the core layer compatible Yocto release codename.
    """
    return d.getVar('LAYERSERIES_COMPAT_core')

python () {
    pn = d.getVar("PN")
    initramfs_image = d.getVar("INITRAMFS_IMAGE")

    if pn == initramfs_image:
        if bb.utils.to_boolean(d.getVar('VIGILES_DISABLE_INITRAMFS_SBOM')):
            d.setVar('VIGILES_DISABLE_INITRAMFS_REPORT', d.getVar('VIGILES_DISABLE_INITRAMFS_SBOM'))
            d.appendVarFlag('do_vigiles_image', 'noexec', "1")
        if bb.utils.to_boolean(d.getVar('VIGILES_DISABLE_INITRAMFS_REPORT')):
            d.appendVarFlag('do_vigiles_check', 'noexec', "1")
}

def vigiles_merge_external_sboms(d, manifest):
    import json
    import os
    import subprocess

    paths = (d.getVar('VIGILES_EXTERNAL_SBOMS', True) or '').split()
    if not paths:
        return manifest

    def enabled(name, default):
        value = d.getVar(name, True)
        return default if value is None else value.strip().lower() in ('1', 'true', 'yes', 'y')

    runtime = d.getVar('VIGILES_EXTERNAL_SBOM_PYTHON', True) or 'python3'
    original_env = d.getVar('BB_ORIGENV', False)
    search_path = (original_env.getVar('PATH', True) if original_env else None) or os.environ.get('PATH', '')
    if not os.path.isabs(runtime):
        runtime = bb.utils.which(search_path, runtime)
    if not runtime or not os.path.isfile(runtime) or not os.access(runtime, os.X_OK):
        log_vigiles_response(d, "ERROR", "Vigiles: Python runtime 3.9 or above was not found; skipping external SPDX merge.", fatal_only=True)
        return manifest

    request = {
        'manifest': manifest,
        'paths': paths,
        'topdir': d.getVar('TOPDIR', True),
        'parents': d.getVar('VIGILES_EXTERNAL_SBOM_PARENTS', True) or '{}',
        'exclude_files': (d.getVar('VIGILES_EXCLUDE', True) or '').split(),
        'include_closed': enabled('VIGILES_INCLUDE_CLOSED_LICENSES', True),
    }
    if enabled('VIGILES_EXTERNAL_SBOM_DEBUG', False):
        request['debug_dir'] = os.path.join(d.getVar('VIGILES_DIR', True), 'debug')
        request['debug_name'] = '%s-%s' % (d.getVar('PN', True), d.getVar('MACHINE', True))
    script = os.path.join(d.getVar('VIGILES_LAYERDIR', True), 'scripts', 'vigiles_spdx_bridge.py')
    try:
        process = subprocess.Popen([runtime, '-I', script], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = process.communicate(json.dumps(request).encode('utf-8'))
        if process.returncode:
            raise RuntimeError("Importer exited with status %d: %s" % (
                process.returncode, stderr.decode('utf-8', 'replace')[-2048:]))
        response = json.loads(stdout.decode('utf-8'))
        if not isinstance(response, dict) or not isinstance(response.get('manifest'), dict):
            raise ValueError("Importer returned an invalid manifest response")
    except Exception as exc:
        log_vigiles_response(d, "ERROR", "Vigiles: External SPDX merge could not run: %s; using original parent SBOM." % exc, fatal_only=True)
        return manifest

    # Log outside the subprocess exception handler so explicit FATAL is retained.
    failures = response.get('failures', [])
    diagnostics = response.get('warnings', []) or failures
    if diagnostics:
        log_vigiles_response(d, "ERROR" if failures else "WARNING",
                            "Vigiles external SPDX import: %s" % '\n'.join(diagnostics), fatal_only=True)
    bb.note("Vigiles: %s" % response.get('summary', 'External SPDX merge completed.'))
    return response['manifest']


vigiles_merge_external_sboms[vardepsexclude] += "BB_ORIGENV"
vigiles_merge_external_sboms[vardeps] += "VIGILES_EXTERNAL_SBOM_DEBUG VIGILES_INCLUDE_CLOSED_LICENSES"


python do_vigiles_image() {
    bb.note("Collecting Vigiles Metadata")
    cve_manifest = vigiles_image_collect(d)
    cve_manifest = vigiles_merge_external_sboms(d, cve_manifest)

    bb.note("Writing Vigiles Metadata")
    vigiles_write_manifest(d, "cve", cve_manifest)
}

addtask do_vigiles_image after do_rootfs before do_image
do_vigiles_image[nostamp] = "1"
do_vigiles_image[vardepsexclude] += "BB_ORIGENV"
do_rootfs[nostamp] = "1"
do_rootfs[recrdeptask] += "do_vigiles_pkg"
do_rootfs[recideptask] += "do_vigiles_pkg"


def vigiles_image_depends(d):
    pn = d.getVar('PN')
    deps = list()
    if bb.data.inherits_class('image', d):
        backfill_pns = d.getVar('VIGILES_BACKFILL').split()
        deps = [ ':'.join([_pn, 'do_vigiles_pkg']) for _pn in backfill_pns ]

        boot_pn = d.getVar('VIGILES_UBOOT_PN') or \
            d.getVar('PREFERRED_PROVIDER_virtual/bootloader') or ''
        if boot_pn:
            deps.append('%s:do_vigiles_uboot_config' % boot_pn)

        kernel_pn = d.getVar('VIGILES_KERNEL_PN') or \
            d.getVar('PREFERRED_PROVIDER_virtual/kernel') or ''
        if kernel_pn:
            deps.append('%s:do_vigiles_kconfig' % kernel_pn)

    return ' '.join(deps)


do_vigiles_image[depends] += " ${@vigiles_image_depends(d)} "


def _get_kernel_pf(d):
    bpn = d.getVar('PREFERRED_PROVIDER_virtual/kernel')
    kdict = tsmeta_read_dictname_vars(d, 'cve', bpn, ['name', 'cve_version']) or {}
    cve_v = kdict.get('cve_version', 'unset')

    vgls_pf = '-'.join([bpn, cve_v])
    return vgls_pf


def _find_config(d, vgls_pf, config_in):
    import shutil

    vgls_timestamp = d.getVar('VIGILES_TIMESTAMP')

    vgls_config_full = '_'.join([vgls_pf, vgls_timestamp])
    config_fname = '.'.join([vgls_config_full, 'config'])
    config_lname = '.'.join([vgls_pf, 'config'])

    bb.debug(1, "Translation: %s -> %s" % (config_fname, config_lname))

    vigiles_config_dir = d.getVar('VIGILES_DIR_KCONFIG')
    vigiles_dir = d.getVar('VIGILES_DIR')
    config_out = os.path.join(vigiles_config_dir, config_fname)
    config_link = os.path.join(vigiles_dir, config_lname)

    if os.path.lexists(config_link):
        os.remove(config_link)

    if not config_in:
        return

    if config_in == 'auto':
        build_dir = os.path.relpath(d.getVar('B'))
        config_in = os.path.join(build_dir, '.config')

    if not os.path.exists(config_in):
        bb.warn("config does not exist, skipping.")
        bb.warn("config path: %s" % config_in)
        return

    if not os.path.exists(vigiles_config_dir):
        bb.utils.mkdirhier(vigiles_config_dir)

    bb.debug(1, "Copy: %s -> %s" %
             (os.path.relpath(config_in), os.path.relpath(config_out)))
    shutil.copy(config_in, config_out)

    bb.debug(1, "Link: %s -> %s" %
             (os.path.relpath(config_link), os.path.relpath(config_out)))
    os.symlink(os.path.relpath(config_out, vigiles_dir), config_link)


python do_vigiles_kconfig() {
    vigiles_collect_pkg_info(d)
    vgls_pf = _get_kernel_pf(d)
    config_in = d.getVar('VIGILES_KERNEL_CONFIG') or ''
    _find_config(d, vgls_pf, config_in)
}


python() {

    pn = d.getVar('PN')
    kernel_pn = d.getVar('VIGILES_KERNEL_PN') or \
        d.getVar('PREFERRED_PROVIDER_virtual/kernel') or ''

    if pn == kernel_pn:
        bb.build.addtask('do_vigiles_kconfig', 'do_savedefconfig', 'do_configure', d)
        d.appendVarFlag('do_vigiles_kconfig', 'depends', ' %s:do_configure' % pn)
}

do_vigiles_kconfig[nostamp] = "1"


def _get_uboot_pf(d):
    from oe import recipeutils as oe

    pn = d.getVar('PN')
    boot_pn = d.getVar('VIGILES_UBOOT_PN') or \
        d.getVar('PREFERRED_PROVIDER_virtual/bootloader') or ''

    if not boot_pn:
        return ''

    pv = tsmeta_read_dictname_single(d, 'pn', boot_pn, 'pv')
    if not pv:
        pv = 'unset'
    (bpv, pfx, sfx) = oe.get_recipe_pv_with_pfx_sfx(pv, 'git')

    vgls_pf = '-'.join([boot_pn, bpv])
    return vgls_pf


python do_vigiles_uboot_config() {
    import shutil

    vigiles_collect_pkg_info(d)
    if not bb.data.inherits_class('uboot-config', d):
        return

    # The following is needed to avoid a configuration conflict
    # when python3.8 is installed on the host system.
    if '_PYTHON_SYSCONFIGDATA_NAME' in os.environ:
        del os.environ['_PYTHON_SYSCONFIGDATA_NAME']

    vgls_pf = _get_uboot_pf(d)
    config_in = d.getVar('VIGILES_UBOOT_CONFIG') or ''

    vgls_timestamp = d.getVar('VIGILES_TIMESTAMP')

    vgls_config_full = '_'.join([vgls_pf, vgls_timestamp])
    config_fname = '.'.join([vgls_config_full, 'config'])
    config_lname = '.'.join([vgls_pf, 'config'])

    bb.debug(1, "Translation: %s -> %s" % (config_fname, config_lname))

    vigiles_config_dir = d.getVar('VIGILES_DIR_KCONFIG')
    vigiles_dir = d.getVar('VIGILES_DIR')
    config_out = os.path.join(vigiles_config_dir, config_fname)
    config_link = os.path.join(vigiles_dir, config_lname)

    if os.path.lexists(config_link):
        os.remove(config_link)

    if not config_in:
        return

    if not os.path.exists(vigiles_config_dir):
        bb.utils.mkdirhier(vigiles_config_dir)

    if os.path.exists(config_in):
        bb.debug(1, "Copy: %s -> %s" %
                 (os.path.relpath(config_in), os.path.relpath(config_out)))
        shutil.copy(config_in, config_out)
    elif config_in == 'auto':
        build_dir = os.path.relpath(d.getVar('B'))
        uboot_machines = (d.getVar('UBOOT_MACHINE') or '').split()
        uboot_configs = (d.getVar('UBOOT_CONFIG') or '').split()
        config_dirs = set([build_dir])

        # Use the configured root directory for single-config builds.
        config_root = d.getVar('KCONFIG_CONFIG_ROOTDIR')
        if config_root:
            config_dirs.add(config_root)

        # Match the variant directories used by uboot-configure.inc.
        for machine, config in zip(uboot_machines, uboot_configs):
            config_dirs.add(os.path.join(build_dir, '%s-%s' % (machine, config)))

        # Support recipes that build in machine-specific directories.
        for machine in uboot_machines:
            config_dirs.add(os.path.join(build_dir, machine))

        config_files = []
        autoconf_files = []

        for ddd in sorted(config_dirs):
            dot_config = os.path.join(ddd, '.config')
            if os.path.exists(dot_config):
                config_files.append(dot_config)
            header = os.path.join(ddd, 'include', 'autoconf.mk')
            if os.path.exists(header):
                autoconf_files.append(header)

        if not config_files and not autoconf_files:
            bb.warn("No U-Boot configuration found in: %s" % ', '.join(sorted(config_dirs)))
            return

        config_set = set()
        config_preamble = list()
        for dot_config in config_files:
            try:
                with open(dot_config, 'r') as cfg_in:
                    f_data = [ f_line.rstrip() for f_line in cfg_in ]
                    config_preamble = f_data[0:3]
                    config_set.update([
                        f_line
                        for f_line in f_data[3:]
                        if f_line.startswith('CONFIG')
                        and f_line.endswith('=y')
                    ])
            except Exception as e:
                bb.warn("Could not read/parse U-Boot .config: %s" % e)

        for header in autoconf_files:
            try:
                with open(header, 'r') as cfg_in:
                    f_data = [ f_line.rstrip() for f_line in cfg_in ]
                    config_set.update([
                        f_line
                        for f_line in f_data
                        if f_line.startswith('CONFIG')
                        and f_line.endswith('=y')
                    ])
            except Exception as e:
                bb.warn("Could not read/parse U-Boot autoconf.mk: %s" % e)
        bb.debug(1, "Writing %d values to : %s" % (len(config_set), config_out))
        with open(config_out, 'w') as f_out:
            print('\n'.join(config_preamble), file=f_out, flush=True)
            print('\n'.join(sorted(list(config_set))), file=f_out, flush=True)
    else:
        bb.warn("config does not exist, skipping.")
        bb.warn("config path: %s" % config_in)
        return

    bb.debug(1, "Link: %s -> %s" %
             (os.path.relpath(config_link), os.path.relpath(config_out)))
    os.symlink(os.path.relpath(config_out, vigiles_dir), config_link)
}


python() {

    pn = d.getVar('PN')
    boot_pn = d.getVar('VIGILES_UBOOT_PN') or \
        d.getVar('PREFERRED_PROVIDER_virtual/bootloader') or ''

    if pn == boot_pn:
        bb.build.addtask('do_vigiles_uboot_config', 'do_rm_work', 'do_compile', d)
        d.appendVarFlag('do_vigiles_uboot_config', 'depends', ' %s:do_compile' % pn) 
}

do_vigiles_uboot_config[nostamp] = "1"


def log_vigiles_response(d, log_type="INFO", msg="", response="", fatal_only=False):
    # Optional imports must not fail the build at nonfatal logging levels.
    def log(l_type, log_buffer):
        if l_type == "DEBUG":
            return bb.debug(1, log_buffer)
        if l_type == "ERROR":
            error_level = d.getVar("VIGILES_ERROR_LEVEL") or ""
            error_level = error_level.upper()
            if error_level not in ["INFO", "WARNING", "ERROR", "FATAL"]:
                bb.fatal("Invalid value for VIGILES_ERROR_LEVEL. Choose from INFO, WARNING, ERROR or FATAL")
            l_type = "WARNING" if fatal_only and error_level != "FATAL" else error_level

        return error_level_map[l_type](log_buffer)
    
    error_level_map = {
        "DEBUG": bb.debug,
        "WARNING": bb.warn,
        "ERROR": bb.error,
        "FATAL": bb.fatal,
        "INFO": bb.plain
    }
    log_buffer = msg or ""
    for line in response.splitlines():
        log_type_list = [lt for lt in error_level_map if line.startswith(lt)]
        if log_type_list:
            log(log_type, log_buffer)
            log_buffer = line
            log_type = log_type_list[0]
        else:
            log_buffer += "\n" + line

    if log_buffer:
        log(log_type, log_buffer)


def _get_export_details(d, vigiles_out):
    export_format = d.getVar('VIGILES_EXPORT_FORMAT')
    export_args = []
    export_path = ""

    if not export_format:
        return export_args, export_path, export_format

    file_format = export_format.strip().lower()
    export_args += ['--export-format', file_format]

    if file_format.startswith("cyclonedx"):
        cyclonedx_format = d.getVar('VIGILES_CYCLONEDX_FORMAT')
        if cyclonedx_format:
            file_format = cyclonedx_format.strip().lower()
            export_args += ['--cyclonedx-format', cyclonedx_format.strip().lower()]

        cyclonedx_version = d.getVar('VIGILES_CYCLONEDX_VERSION')
        if cyclonedx_version:
            export_args += ['--cyclonedx-version', cyclonedx_version.strip().lower()]
    elif file_format == "spdx_3-sbom-vex":
        file_format = "json"
    elif file_format == "pdfsummary":
        file_format = file_format[:3]

    export_path = vigiles_out.replace(".txt", "") + "." + file_format
    export_args += ['--export-path', export_path]

    return export_args, export_path, file_format


python do_vigiles_check() {
    v_dir = d.getVar('VIGILES_DIR')
    m_max_len = int(d.getVar('VIGILES_MANIFEST_NAME_MAX_LENGTH'))
    v_tstamp = d.getVar('VIGILES_TIMESTAMP')

    # truncate manifest_name to acceptable configured length
    _name = d.getVar('VIGILES_MANIFEST_NAME')[:m_max_len]
    _imgdirname = d.getVar('VIGILES_MANIFEST_NAME')[:m_max_len - 1]

    v_imgdir = _get_imgdir(v_dir, _imgdirname)

    vigiles_in = _get_vlink(v_dir, _name, m_max_len, d.getVar('VIGILES_MANIFEST_SUFFIX'))
    vigiles_out = _get_vout_path(v_imgdir, _name, m_max_len, v_tstamp, d.getVar('VIGILES_REPORT_SUFFIX'))
    vigiles_link = _get_vlink(v_dir, _name, m_max_len, d.getVar('VIGILES_REPORT_SUFFIX'))

    # The following is needed to avoid a configuration conflict
    # when python3.8 is installed on the host system.
    if '_PYTHON_SYSCONFIGDATA_NAME' in os.environ:
        del os.environ['_PYTHON_SYSCONFIGDATA_NAME']

    vigiles_kconfig = os.path.join(d.getVar('VIGILES_DIR'),
                                   '.'.join([_get_kernel_pf(d), 'config']))
    vigiles_uconfig = os.path.join(d.getVar('VIGILES_DIR'),
                                   '.'.join([_get_uboot_pf(d), 'config']))
    queue_jobs = bb.utils.to_boolean(d.getVar('VIGILES_QUEUE_JOBS'), False)
    export_format = d.getVar('VIGILES_EXPORT_FORMAT')
    if queue_jobs and export_format:
        log_vigiles_response(
            d,
            "ERROR",
            "Vigiles: 'VIGILES_QUEUE_JOBS' and 'VIGILES_EXPORT_FORMAT' cannot be used together."
        )
        return

    bb.utils.export_proxies(d)

    def run_checkcves(d, cmd, args=[]):
        bb.debug(1, "Checking CVEs against Vigiles Database")
        bb.debug(1, "Using Manifest at: %s" % os.path.relpath(vigiles_in))
        bb.debug(1, "Writing Report to: %s" % os.path.relpath(vigiles_link))

        if os.path.exists(vigiles_kconfig):
            bb.debug(1, "Using Kernel Config: %s" % os.path.relpath(vigiles_kconfig))
            args = args + ['-k', vigiles_kconfig]

        if os.path.exists(vigiles_uconfig):
            bb.debug(1, "Using U-Boot Config: %s" % os.path.relpath(vigiles_uconfig))
            args = args + ['-u', vigiles_uconfig]

        ecosystems = d.getVar('VIGILES_ECOSYSTEMS')
        if ecosystems:
            bb.debug(1, "Using Ecosystems: %s" % ecosystems)
            args = args + ['-e', ecosystems]

        subscribe = d.getVar('VIGILES_NOTIFICATION_FREQUENCY')
        if subscribe:
            bb.debug(1, "Setting SBOM report notification frequency to: %s" % subscribe)
            args = args + ['-s', subscribe]
        
        sbom_token_path = d.getVar('VIGILES_DOWNLOAD_SBOM_TOKEN_PATH')
        if sbom_token_path and not queue_jobs:
            bb.debug(1, "SBOM token will be saved to : %s" % sbom_token_path)
            args = args + ['--sbom-token-path', sbom_token_path]

        vigiles_env = os.environ.copy()

        #
        # The following logic allows the Key File and Dashboard Config to be
        # overridden by the user's environment -- if a build system sets a
        # generic key in local.conf (e.g. for automated builds), but a
        # developer wants/needs to use their own private credentials, those can
        # set in the shell environment.
        # They are handled in following way -- forwarding the values from the
        # original shell environment, but still passing the local.conf values on
        # the command line -- for compatibility with other Vigiles implementations.
        _orig_env = d.getVar('BB_ORIGENV', False)
        vigiles_env['VIGILES_KEY_FILE'] = _orig_env.getVar('VIGILES_KEY_FILE') or ''
        vigiles_env['VIGILES_DASHBOARD_CONFIG'] = _orig_env.getVar('VIGILES_DASHBOARD_CONFIG') or ''
        vigiles_env['VIGILES_SUBFOLDER_NAME'] = _orig_env.getVar('VIGILES_SUBFOLDER_NAME') or ''

        conf_key = d.getVar('VIGILES_KEY_FILE')
        if conf_key:
            args = args + ['-K', conf_key]
        conf_dashboard = d.getVar('VIGILES_DASHBOARD_CONFIG')
        if conf_dashboard:
            args = args + ['-C', conf_dashboard]
        conf_subfolder_name = d.getVar('VIGILES_SUBFOLDER_NAME')
        if conf_subfolder_name:
            args = args + ['-F', conf_subfolder_name]

        vigiles_env['LINUXLINK_SERVER'] = _orig_env.getVar('LINUXLINK_SERVER') or ''

        _upload_only = bb.utils.to_boolean(d.getVar('VIGILES_UPLOAD_ONLY'), False)
        if _upload_only:
            args = args + ['-U']

        if queue_jobs:
            args = args + ['--queue-jobs']

        job_timeout = d.getVar('VIGILES_JOB_TIMEOUT_SECONDS')
        if job_timeout:
            args = args + ['--timeout', job_timeout]

        # Vigiles uses python3, and needs to use the Host-installed instance
        # to avoid racing against the removal of the Yocto-built native
        # instance when 'INHERIT += rm_work' is used.

        env_path = vigiles_env.get('PATH').split(os.path.pathsep)
        hosttools_dir = d.getVar('HOSTTOOLS_DIR')

        env_path.insert(0, hosttools_dir)
        vigiles_env['PATH'] = os.path.pathsep.join(env_path)

        layerdir = d.getVar('VIGILES_LAYERDIR')
        path = os.path.join(layerdir, "scripts", cmd)

        args = [path] + args

        bb.debug(1, "Vigiles Command Line: %s" % (" ").join(args))
        bb.debug(1, "Vigiles: Using Path: %s" % vigiles_env.get('PATH'))
        return bb.process.run(args, env=vigiles_env)

    _check_disabled = bb.utils.to_boolean(d.getVar('VIGILES_DISABLE_CHECK'), False)
    if _check_disabled:
        bb.plain("Vigiles: Skipping Check for %s" % d.getVar('VIGILES_MANIFEST_NAME')[:int(d.getVar('VIGILES_MANIFEST_NAME_MAX_LENGTH'))])
        return

    bb.utils.mkdirhier(os.path.dirname(vigiles_out))

    vigiles_export_args, vigiles_export_report_path, file_format = _get_export_details(d, vigiles_out)
    try:
        check_args = [ '-m', vigiles_in, '-o', vigiles_out ] + vigiles_export_args
        check_out, _ = run_checkcves(d, "checkcves.py", check_args)

        log_vigiles_response(d, response=check_out)

        if os.path.exists(vigiles_out):
            if os.path.lexists(vigiles_link):
                os.remove(vigiles_link)
            os.symlink(os.path.relpath(vigiles_out, os.path.dirname(vigiles_link)), vigiles_link)
        if os.path.exists(vigiles_export_report_path):
            export_vlink = _get_vlink(v_dir, _name, m_max_len, d.getVar('VIGILES_REPORT_SUFFIX').replace('.txt', '')) + '.' + file_format
            if os.path.lexists(export_vlink):
                os.remove(export_vlink)
            os.symlink(os.path.relpath(vigiles_export_report_path, os.path.dirname(export_vlink)), export_vlink)

    except bb.process.NotFoundError as err:
        log_vigiles_response(d, "ERROR", "Vigiles: checkcves.py could not be found:\n", str(err))
    except Exception as err:
        log_vigiles_response(d, "ERROR", "Vigiles: run_checkcves failed:\n", str(err))
}


addtask do_vigiles_check after do_image before do_image_complete
do_vigiles_check[nostamp] = "1"
do_vigiles_check[vardepsexclude] = "BB_ORIGENV"
do_vigiles_check[network] = "1"

def _validate_sbom_download_args(d):
    from tsmeta.constants import DOWNLOAD_SBOM_OPTIONS

    sbom_type = (d.getVar("VIGILES_DOWNLOAD_SBOM_SPEC") or "").lower()
    sbom_format = (d.getVar("VIGILES_DOWNLOAD_SBOM_FORMAT") or "").lower()
    sbom_version = (d.getVar("VIGILES_DOWNLOAD_SBOM_VERSION") or "").strip()

    valid_types = list(DOWNLOAD_SBOM_OPTIONS)

    if sbom_type not in valid_types:
        raise ValueError(
            "Invalid sbom specification '%s' selected. Choose from %s" % (
                sbom_type,
                valid_types
            ))

    download_options = DOWNLOAD_SBOM_OPTIONS[sbom_type]
    valid_versions = tuple(download_options.keys())
    if sbom_version not in valid_versions:
        raise ValueError(
            "Invalid sbom version '%s' for '%s'. Choose from %s" % (
                sbom_version,
                sbom_type,
                valid_versions
            ))

    valid_formats = download_options[sbom_version]
    if sbom_format not in valid_formats:
        raise ValueError(
            "Invalid file format '%s' for '%s' version '%s'. Choose from %s" % (
                sbom_format,
                sbom_type,
                sbom_version,
                valid_formats
            ))


python do_vigiles_download_sbom() {
    import os
    import datetime

    if bb.utils.to_boolean(d.getVar("VIGILES_QUEUE_JOBS"), False):
        bb.warn("Vigiles: SBOM download skipped because VIGILES_QUEUE_JOBS is enabled")
        return

    token_path = d.getVar("VIGILES_DOWNLOAD_SBOM_TOKEN_PATH")
    if not os.path.exists(token_path):
        log_vigiles_response(d, "ERROR", "Vigiles: SBOM token file not found: %s" % token_path)
        return

    try:
        with open(token_path, "r") as f:
            token = f.read().strip()
    except IOError as e:
        log_vigiles_response(d, "ERROR", "Vigiles: Failed to read token file %s: %s" % (token_path, str(e)))
        return

    if not token:
        log_vigiles_response(d, "ERROR", "Vigiles: SBOM token file is empty: %s" % token_path)
        return

    keyfile = d.getVar("VIGILES_KEY_FILE")
    if not os.path.exists(keyfile):
        log_vigiles_response(d, "ERROR", "Vigiles: API key not found")
        return

    vigiles_bin = d.getVar("VIGILES_BIN_PATH")
    if not vigiles_bin:
        vigiles_bin = os.path.join(d.getVar("STAGING_BINDIR_NATIVE"), "vigiles")

    if not os.path.exists(vigiles_bin):
        log_vigiles_response(d, "ERROR", "Vigiles: vigiles binary not found at %s" % vigiles_bin)
        return
    
    bb.plain("Vigiles: Using vigiles binary at %s" % vigiles_bin)

    img_dir = d.getVar("VIGILES_DOWNLOAD_SBOM_DEPLOY_DIR")
    timestamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S")

    sbom_type = (d.getVar("VIGILES_DOWNLOAD_SBOM_SPEC") or "").lower()
    sbom_version = (d.getVar("VIGILES_DOWNLOAD_SBOM_VERSION") or "").strip()

    if sbom_type and not sbom_version:
        if sbom_type == "cyclonedx":
            d.setVar("VIGILES_DOWNLOAD_SBOM_VERSION", d.getVar("VIGILES_DEFAULT_CYCLONEDX_VERSION"))
        else:
            d.setVar("VIGILES_DOWNLOAD_SBOM_VERSION", d.getVar("VIGILES_DEFAULT_SPDX_VERSION"))

        sbom_version = (d.getVar("VIGILES_DOWNLOAD_SBOM_VERSION") or "").strip()

    sbom_format = (d.getVar("VIGILES_DOWNLOAD_SBOM_FORMAT") or "").lower()

    try:
        _validate_sbom_download_args(d)
    except ValueError as err:
        log_vigiles_response(d, "ERROR", "Vigiles: %s" % str(err))
        return
    
    sbom_name = "%s-%s" % (d.getVar("VIGILES_MANIFEST_NAME"), d.getVar("MACHINE"))
    if sbom_format == "tag":
        output_extension = "spdx"
    elif sbom_format == "json-ld":
        output_extension = "json"
    else:
        output_extension = sbom_format

    sbom_suffix = "-sbom.%s" % output_extension
    sbom_max_len = int(d.getVar("VIGILES_MANIFEST_NAME_MAX_LENGTH"))

    output_path = _get_vout_path(img_dir, sbom_name, sbom_max_len, timestamp, sbom_suffix)
    link_path = _get_vlink(img_dir, sbom_name, sbom_max_len, sbom_suffix)

    cmd = [
        vigiles_bin,
        "-k", keyfile,
        "manifest", "download", token,
        "-f", sbom_type,
        "-i", sbom_format,
        "-v", sbom_version,
        "-o", output_path
    ]

    bb.plain("Vigiles: Downloading %s-%s SBOM" % (sbom_type, sbom_version))

    try:
        stdout, stderr = bb.process.run(cmd)
        log_vigiles_response(d, response=stdout)
    except Exception as err:
        log_vigiles_response(d, "ERROR", "Vigiles: SBOM download failed:\n", str(err))
        return

    if stderr:
        log_vigiles_response(d, "WARNING", "Vigiles: %s" % stderr)
        
    if os.path.exists(output_path):
        if os.path.lexists(link_path):
            os.remove(link_path)

        os.symlink(os.path.relpath(output_path, os.path.dirname(link_path)), link_path)
        bb.debug(1, "Vigiles: Created symlink: %s -> %s" % (link_path, output_path))
        bb.plain("Vigiles: Successfully downloaded SBOM to %s" % link_path)
    else:
        log_vigiles_response(d, "ERROR", "Vigiles: Failed to download SBOM")
        return
}

do_vigiles_download_sbom[network] = "1"

python () {
    import os
    
    if not bb.utils.to_boolean(d.getVar("VIGILES_ENABLE_DOWNLOAD_SBOM")):
        return

    if not bb.data.inherits_class('image', d):
        return
    
    bb.build.addtask("do_vigiles_download_sbom", "do_image_complete", "do_vigiles_check", d)
             
    vigiles_bin = d.getVar("VIGILES_BIN_PATH")
    if not os.path.exists(vigiles_bin):
        bb.debug(1, "Vigiles: User defined vigiles binary not found, vigiles-cli will be installed.")
        d.appendVarFlag("do_vigiles_download_sbom", "depends", " vigiles-cli-native:do_populate_sysroot")      
}
