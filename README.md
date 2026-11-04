What is meta-timesys?
=====================

This Yocto layer provides scripts for SBOM generation used for vulnerability monitoring and notification as part of the **[Vigiles](https://www.lynx.com/solutions/vulnerability-mitigation-management)** product offering.


What is Vigiles?
================

Vigiles is a vulnerability management tool that provides build-time Yocto CVE Analysis of target images. It does this by collecting metadata about packages to be installed and uploading it to be compared against the Vigiles CVE database.A high-level overview of the detected vulnerabilities is returned and a full detailed analysis can be viewed online.


To request a trial account, please get in touch with us at sales@timesys.com


Pre-Requisites
==============

A BitBake build environment is required for the Vigiles CVE Scanner to evaluate the potential risk of a target system. 

The fastest way to use the Vigiles CVE Scanner is to integrate it into your existing BSP (clone alongside other layers, add to bblayers.conf). 

If you do not already have an environment configured, you can bootstrap a minimal setup. This can be done either using a manual setup or the `bitbake-setup` method.

### Review the Yocto system requirements here:

https://docs.yoctoproject.org/wrynose/ref-manual/system-requirements.html#system-requirements

### *Using manual setup*

Clone bitbake and openembedded-core

```sh
git clone https://git.openembedded.org/bitbake -b 2.18
git clone https://git.openembedded.org/openembedded-core -b wrynose
```
If you also want to include the poky reference distro, clone meta-yocto

```sh
git clone https://git.yoctoproject.org/meta-yocto -b wrynose
```

Activate the build environment

```sh
TEMPLATECONF="$PWD/openembedded-core/meta/conf/templates/default"
source openembedded-core/oe-init-build-env
```


### *Using bitbake-setup*

Clone bitbake

```sh
git clone https://git.openembedded.org/bitbake -b 2.18
```

Run the bitbake-setup tool included in the bitbake source tree

```sh
./bitbake/bin/bitbake-setup init
```

This will start an interactive prompt where you can choose the target distro, machine, and other configuration options. Once complete, it will automatically fetch the layers and prepare the build environment.

Activate the build environment

```sh
source bitbake-builds/<setup_dir>/build/init-build-env
```


Using Vigiles
=============

### Add meta-timesys to _conf/bblayers.conf_

Clone meta-timesys

```sh
git clone https://github.com/TimesysGit/meta-timesys.git -b wrynose
```

Follow the format of the file and add the path to meta-timesys after the layers you have included.

```
BBLAYERS += "${TOPDIR}/../layers/meta-timesys"
```


### Append _vigiles_ to **INHERIT** in _conf/local.conf_

```
INHERIT += "vigiles"
```

### Check an Image for CVEs

When you build any image, the Vigiles CVE Scanner will execute automatically:

```sh
bitbake core-image-minimal
```


### Review the Output

An overview will be printed to the console after the check is complete and a persistent local summary will be created in the 
_vigiles/\<image name\>/_ directory for that build. A symlink is created to the latest report at _vigiles/\<image name\>-report.txt_:

```sh
$ readlink vigiles/core-image-minimal-report.txt
core-image-minimal/core-image-minimal-2019-06-07_19.22.40-report.txt
```


##### Console Output
```
Vigiles: Requesting image analysis ...


-- Vigiles CVE Report --

	View detailed online report at:
	  https://vigiles.lynx.com/cves/reports/ODUzOA.D9xLIQ.KKiK2E76n---q6_-KmJrsZ9ap9Y

	Unfixed: 62 (0 RFS, 60 Kernel, 2 Toolchain)
	Unfixed, Patch Available: 7 (2 RFS, 0 Kernel, 5 Toolchain)
	Fixed: 0 (0 RFS, 0 Kernel, 0 Toolchain)
	High CVSS: 30 (2 RFS, 24 Kernel, 4 Toolchain)

	Local summary written to:
	  vigiles/core-image-minimal/core-image-minimal-2019-06-07_19.22.40-report.txt
```


Interpreting the Results
========================

### Console Output

A CVE summary is printed and contains the following:

* "Unfixed" CVEs are existing CVEs that have been reported against packages to be installed.

* "Patch Available" CVEs have a fix available in the meta-timesys-security layer.
  If the layer is already included, then you may need to update your copy.

* "Fixed" CVEs are those that originally existed in packages to be installed, but have been fixed/mitigated by subsequent patches.

* "CPU" CVEs are filed against the hardware. They may be fixed or mitigated in other components such as the kernel or compiler.

* "High CVSS" CVEs are those that are of utmost priority and require immediate attention, based on their Common Vulnerability Scoring System (v3) ranking.

Additionally, the distribution of the vulnerabilities across system components will be displayed.


### Online Report

The Vigiles CVE online report specified in the output provides a dashboard interface for examining all known details about each CVE detected, including the affected version ranges, priority and existing mitigations.


### Local Summary

The local summary includes console output and descriptive information about the report instance. It also includes detailed information about each CVE detected during the scan and any fixes that have been applied. Below is an example from a generated report.

```
-- Recipe CVEs --
        Recipe:  glibc
        Version: 2.28
        CVE ID:  CVE-2019-9192
        URL:     https://nvd.nist.gov/vuln/detail/CVE-2019-9192
        CVSSv3:  7.5
        Vector:  NETWORK
        Status:  Unfixed

        Recipe:  glibc
        Version: 2.28
        CVE ID:  CVE-2016-10739
        URL:     https://nvd.nist.gov/vuln/detail/CVE-2016-10739
        CVSSv3:  5.3
        Vector:  LOCAL
        Status:  Unfixed, Patch Available
        Patched in meta-timesys-security commit(s):
        * bfb9cf83582e4cffd6c9cdbadddc68302fa350cc

        Recipe:  linux-yocto
        Version: 4.18.27
        CVE ID:  CVE-2019-9162
        URL:     https://nvd.nist.gov/vuln/detail/CVE-2019-9162
        CVSSv3:  7.8
        Vector:  LOCAL
        Status:  Unfixed
```


### CVE Manifest

The Vigiles CVE Scanner creates and sends a manifest describing your build to the Vigiles Server. This manifest is located at

```sh
$ readlink vigiles/core-image-minimal-cve.json 
core-image-minimal/core-image-minimal-2019-09-09_23.08.28-cve.json
```

In the event that something goes wrong, or if the results seem incorrect, this file may offer insight as to why.
It's important to include this file with any support request.


Advanced Usage
==============

### Custom Manifest and Report Names

By default, the Vigiles Manifest and CVE Report files are named after the base
image that is built (from the Yocto variable "IMAGE_BASENAME"). This can be
overridden with by setting the configuration variable "VIGILES_MANIFEST_NAME" in _conf/local.conf_:

```
VIGILES_MANIFEST_NAME = "Custom-Build-Name"
```

Instead of e.g.

```
./vigiles
├── core-image-minimal/
├── core-image-minimal-cve.json
└── core-image-minimal-report.txt
```

.. this will be the result:

```
./vigiles
├── Custom-Build-Name/
├── Custom-Build-Name-cve.json -> Custom-Build-Name/Custom-Build-Name-2020-11-25_20.28.09-cve.json
└── Custom-Build-Name-report.txt -> Custom-Build-Name/Custom-Build-Name-2020-11-25_20.28.09-report.txt
```


### Whitelisting CVEs
Some packages may have CVEs associated with them that are known to not affect
a particular machine or configuration. 
A user may set the VIGILES_WHITELIST variable in local.conf to
the path of a CSV file containing a list of CVEs to omit from the Vigiles
Report.

The CSV expects CVE ID (required field) and package, version, and description (optional fields) per line. 
Any additional fields will be ignored.

For example both are valid

<pre>
$ cat $HOME/projects/yocto/vigiles-not-affected.csv

cve-id,package,version,description
CVE-2019-1010023,glibc,2.39,External whitelist
CVE-2019-1010024,glibc,2.39,External whitelist

</pre>

<pre>
$ cat $HOME/projects/yocto/vigiles-not-affected.csv

CVE-2019-1010023
CVE-2019-1010024
</pre>



### Kernel Config Filter

The Vigiles CVE Scanner can be configured to upload a Linux Kernel _.config_ file along with the SBOM. This filter will reduce the number of kernel CVEs reported by removing those related to features which are not being built for your kernel. There are 2 ways to enable this feature -- Automatic Detection or Manual Specification

* Automatic Detection

This will use the _.config_ for the kernel specified in ```PREFERRED_PROVIDER_virtual/kernel``` once the yocto task ```do_configure``` is executed. 


```
VIGILES_KERNEL_CONFIG = "auto"
```


* Manual Specification

**NOTE: This must be a _full_ kernel config, not a defconfig!**

```
VIGILES_KERNEL_CONFIG = "/projects/kernel/linux-4.14-ts+imx-1.0/.config"
```


### U-Boot Config Filter

The Vigiles CVE Scanner can be configured to upload a U-Boot _.config_ file along with the SBOM. This filter will reduce the number of U-Boot CVEs reported by removing those related to features which are not being built for your U-Boot. There are 2 ways to enable this feature -- Automatic Detection or Manual Specification

* Automatic Detection

This will use the _.config_ for the U-Boot specified in ```PREFERRED_PROVIDER_virtual/bootloader``` once the Yocto task ```do_configure``` is executed. 


```
VIGILES_UBOOT_CONFIG = "auto"
```


* Manual Specification

**NOTE: This must be a _full_ U-Boot config, not a defconfig!**

```
VIGILES_UBOOT_CONFIG = "</projects/uboot/uboot-2020.04/.config>"
```


### Specifying a Vigiles API Key File

A Vigiles API Key is required to run the Vigiles CVE Scanner and generate CVE reports.

To use an alternate key, or a key in a non-default location, you can specify the location in _conf/local.conf_ with a statement like the following:

```
VIGILES_KEY_FILE = "/tools/timesys/linuxlink_key"
```

If set, this option can be overridden on the command line by setting the
environment variable VIGILES_KEY_FILE to the location of an alternate Key
File. This feature can be used by developers to use a personal/local key
without having to change a shared local.conf for a board.


### Specifying a Product or Manifest

By default your manifest will be uploaded to the top-level folder of your "Private Workspace" Product on the Vigiles Dashboard. This can be changed by downloading the "Dashboard Config" for an alternative Product and/or Folder and specifying it in your local.conf file.

If set, this option can be overridden on the command line by setting the
environment variable VIGILES_DASHBOARD_CONFIG to the location of an alternate
Dashboard Config file. This feature can be used by developers to use a
personal/local key without having to change a shared local.conf for a board.

>New Products can be defined by clicking on the "New Product" product link and specifying a name. To download the Dashboard Config for the top-level folder of that Product, click on the "Product Settings" link and you will see a preview of the dashboard config file. You can copy the contents and create the file for yourself or choose to download it with the buttons on the right.


>Once a new product is created, sub-folders may be created by clicking on the "Create Folder" and specifying a name. The Dashboard Config for that Folder (in that Product) may be downloaded by first clicking on/opening the Folder, then clicking the "Folder Settings" link and choosing to copy or download the config for that folder.

Dashboard Config files will be downloaded by default to e.g. ```"${HOME}/Downloads/<product name>_<folder name>_dashboard_config"```. Once moving and/or renaming it as necessary, you can control the behavior of Vigiles with meta-timesys by modifying ```conf/local.conf``` to set the appropriate variable:


```sh
VIGILES_DASHBOARD_CONFIG = "${HOME}/timesys/dashboard_config"
```


### Dynamic subfolder creation
If a Dashboard Config is used, a subfolder name can be specified for dynamic folder creation. Manifests will be uploaded to a subfolder with this name within the location specified in the Dashbord Config. If one does not exist, it will be created. This option will be overridden by the environment variable ```VIGILES_SUBFOLDER_NAME```. You can control the behavior of Vigiles with meta-timesys by modifying ```conf/local.conf``` to set the appropriate variable:

```sh
VIGILES_SUBFOLDER_NAME = "Release X.x"
```


### Including External SPDX SBOMs

Use `VIGILES_EXTERNAL_SBOMS` to include packages from external SPDX SBOMs in the
image's Vigiles SBOM. Files may come from any build system or generator. The
combined SBOM is written to the usual output file and uploaded as usual.

| SPDX version | Input formats |
| --- | --- |
| 2.2 / 2.3 | Tag/Value, JSON, YAML, XML, RDF/XML |
| 3.0.1 | JSON-LD |

Prepare a Python 3.9+ environment before building. For container builds, install
it inside the container:

```sh
python3.9 -m venv /path/to/spdx-venv
/path/to/spdx-venv/bin/python -m pip install \
    'spdx-tools==0.8.3' 'spdx-python-model==0.0.5' 'packageurl-python==0.16.0'
```

Add the interpreter and input paths to `conf/local.conf`:

```bitbake
VIGILES_EXTERNAL_SBOM_PYTHON = "/path/to/spdx-venv/bin/python"
VIGILES_EXTERNAL_SBOMS = "${TOPDIR}/sboms/application.spdx.json ${TOPDIR}/sboms/firmware.spdx.json"
```

Input paths are separated by whitespace; relative paths resolve against
`${TOPDIR}`. Paths containing whitespace are not supported. BitBake does not
install the Python dependencies. Leave `VIGILES_EXTERNAL_SBOMS` empty to disable
importing.

Existing image package metadata takes precedence. Other versions are included
as additional packages, with limited identifier and dependency details. Packages
without a version or a uniquely versioned PURL are skipped with a warning.
Invalid files or missing runtime dependencies also warn and skip the affected
import. Set `VIGILES_ERROR_LEVEL = "FATAL"` to fail on rejected inputs or an
unavailable runtime.

Inputs attach to the image root by default. To select an existing package or
application parent, use its exact package key:

```bitbake
VIGILES_EXTERNAL_SBOM_PARENTS = '{"${TOPDIR}/sboms/application.spdx.json": {"type": "package", "key": "demopackage"}}'
```

Unresolved parents fall back to the image root with a warning. Attachment uses
entry points and preserves build/runtime scopes and transitive dependencies;
unsafe links warn and are skipped. Generic SPDX dependencies are treated as
runtime dependencies.

For troubleshooting, set `VIGILES_EXTERNAL_SBOM_DEBUG = "1"` to save source
content, normalized records and diagnostics under `${VIGILES_DIR}/debug`.


### Specifying Additional Packages to Check

In some cases, a BSP may want to include packages that are built outside of
the Bitbake/Yocto process. If this is required, ```VIGILES_EXTRA_PACKAGES```
may be used to specify one or more CSV (comma-separated-value) files that
describe the extra packages to include in the CVE check.

For example, one may set this in their local.conf:

```
VIGILES_EXTRA_PACKAGES = "${HOME}/projects/this-bsp/non-yocto/yocto-extra.csv"
```

or perhaps:

```
VIGILES_EXTRA_PACKAGES = " \
	${HOME}/projects/this-bsp/non-yocto/yocto-extra-boot.csv \
	${HOME}/projects/this-bsp/non-yocto/yocto-extra-ui.csv   \
"
```

In order to explicitly include packages which are built by the Bitbake/Yocto
process but for some reason not present in rootfs manifest (e.g.
some bootloader or custom firmware may be not picked up through the recursive
RDEPENDS for the image), ```VIGILES_EXTRA_BACKFILL``` may be used.

For example, one may set this in their local.conf:

```
VIGILES_EXTRA_BACKFILL = "some-firmware-package"
```


##### CSV Format

The CSV files consist of an optional header and the following fields:

* Product - the CPE Name that packages use in CVEs
* (optional) Version - the version of the package used.
* (optional) License - the license of the package used

The following example shows the accepted syntax for expressing extra packages:

```sh
$ cat yocto-extra.csv
product,version,license
avahi,0.6
bash,4.0
bash,4.1,GPL 3.0
busybox,
udev,,"GPLv2.0+, LGPL-2.1+"
```


### Excluding Packages From the CVE Check

In some cases, a BSP may want to _exclude_ packages from the Vigiles Report;
for instance to condense the output by removing packages that are 'installed'
but have no files (e.g. packagegroups or those that only install data files).

This can be done by setting ```VIGILES_EXCLUDE``` to a space-separated list
of one or more CSV files that contain a list of packages to drop from the
generated manifest before it is submitted for the CVE check.

For example, in ```conf/local.conf```:

```
VIGILES_EXCLUDE = "${TOPDIR}/vigiles-exclude.csv"
```

And in ```${TOPDIR}/vigiles-exclude.csv```:


```
linux-libc-headers
opkg-utils
packagegroup-core-boot
```

>Note: filtering of packages is performed as the final step in constructing
>the manifest, after any additional packages are included.


### Uploading the Manifest (Only)

In some cases, it may be desired to upload the Vigiles Manifest for a build
without generating a CVE Report. This can speed up build times and ease
reporting of automated bulk builds.

This behavior can be enabled by setting the boolean variable
```VIGILES_UPLOAD_ONLY``` to '1' or 'True' in ```conf/local.conf```


```
VIGILES_UPLOAD_ONLY = "1"
```

Instead of a text report and a link to the online report, a link to the
Vigiles Dashboard (as specified with VIGILES_DASHBOARD_CONFIG) or Private Workspace
(if no dashboard config is specified) will be displayed, from where it can then be
scanned by the Vigiles Service.


### Exclude packages with "CLOSED" License in SBOM

Packages that have a closed license are included in the SBOM by default.

To exclude these packages, set ```VIGILES_INCLUDE_CLOSED_LICENSES```
to "0" or "False" in ```conf/local.conf```.

```
VIGILES_INCLUDE_CLOSED_LICENSES = "0"
```


### Exclude native and build-only packages in SBOM

To exclude all packages except backfill packages (packages built during the BitBake process
but not listed in the SBOM, because they may not be a part of the final rootfs manifest or 
dependencies of its packages e.g., glibc) and packages present in rootfs
manifest, set VIGILES_SBOM_ROOTFS_MANIFEST_ONLY = "1"

**Note:** This might result in the SBOM which is not NTIA compliant.


### Disable SBOM and Report generation for initramfs image

SBOM and report generation for the initramfs image can be disabled in local conf.
Both Initramfs SBOM and report are generated by default if INITRAMFS_IMAGE is set.

To disable initramfs SBOM generation set VIGILES_DISABLE_INITRAMFS_SBOM = "1"

Note: If Generating initramfs SBOM is disabled it will disable initramfs report generation by default.

```
VIGILES_DISABLE_INITRAMFS_SBOM = "1"
```

To disable initramfs report generation only, set VIGILES_DISABLE_INITRAMFS_REPORT = "1"
```
VIGILES_DISABLE_INITRAMFS_REPORT = "1"
```

### Setting Error Level for Vigiles Errors

Users can configure the VIGILES_ERROR_LEVEL in conf/local.conf to control how errors related to vigiles check are logged. Depending on the specific use case, the error level can be set to `FATAL`, `ERROR`, `WARNING` or `INFO` to log error messages as bitbake's fatal, error, warn or plain logs. The default is set to `INFO`.

```
VIGILES_ERROR_LEVEL = "FATAL"
```

### Specifying ecosystems that should be used for generating report (Enterprise Vigiles Only)

Ecosystems could be specified to include ecosystem specific vulnerabilities into the vulnerability report.
This feature is currently available for Enterprise vigiles only.

To specify ecosystems to be used set VIGILES_ECOSYSTEMS to a comma seperated string of ecosystems

```
VIGILES_ECOSYSTEMS = "Linux, Maven, PyPI, Ubuntu:20.04:LTS"
```

To include all the ecosystems set VIGILES_ECOSYSTEMS to "all"

```
VIGILES_ECOSYSTEMS = "all"
```

Below is the list of valid ecosystems that can be used
```
AlmaLinux:
['AlmaLinux', 'AlmaLinux:8', 'AlmaLinux:9']

Alpine:
['Alpine', 'Alpine:v3.10', 'Alpine:v3.11', 'Alpine:v3.12', 'Alpine:v3.13', 'Alpine:v3.14', 'Alpine:v3.15', 'Alpine:v3.16',
 'Alpine:v3.17', 'Alpine:v3.18', 'Alpine:v3.19', 'Alpine:v3.2', 'Alpine:v3.20', 'Alpine:v3.3', 'Alpine:v3.4', 'Alpine:v3.5',
 'Alpine:v3.6', 'Alpine:v3.7', 'Alpine:v3.8', 'Alpine:v3.9']

Debian:
['Debian', 'Debian:10', 'Debian:11', 'Debian:12', 'Debian:13', 'Debian:3.0', 'Debian:3.1', 'Debian:4.0', 'Debian:5.0',
 'Debian:6.0', 'Debian:7', 'Debian:8', 'Debian:9']

Rocky:
['Rocky Linux', 'Rocky Linux:8', 'Rocky Linux:9']

Ubuntu:
['Ubuntu', 'Ubuntu:14.04:LTS', 'Ubuntu:16.04:LTS', 'Ubuntu:18.04:LTS', 'Ubuntu:20.04:LTS', 'Ubuntu:22.04:LTS', 'Ubuntu:23.10',
 'Ubuntu:24.04:LTS', 'Ubuntu:Pro:14.04:LTS', 'Ubuntu:Pro:16.04:LTS', 'Ubuntu:Pro:18.04:LTS', 'Ubuntu:Pro:20.04:LTS',
 'Ubuntu:Pro:22.04:LTS', 'Ubuntu:Pro:24.04:LTS']

Others:
['Android', 'Bitnami', 'CRAN', 'GIT', 'GSD', 'GitHub Actions', 'Go', 'Hackage', 'Hex', 'Linux', 'Maven', 'NuGet', 'OSS-Fuzz',
 'Packagist', 'Pub', 'PyPI', 'RubyGems', 'SwiftURL', 'UVI', 'crates.io', 'npm']

```


### Subscribe SBOM Report Notification (Enterprise Vigiles Only)

SBOM report notifications can be configured in `local.conf` using `VIGILES_NOTIFICATION_FREQUENCY`. This setting allows users to set notification frequency for their report
This feature is currently available for Enterprise vigiles only.

By default, it is empty (`""`), meaning no subscription setting will be applied

To enable notifications, set one of the following values:

```
"none", "daily", "weekly", "monthly"
```

For example, To enable weekly notifications, set:

```
VIGILES_NOTIFICATION_FREQUENCY = "weekly"
```


### Package Lifecycle Information

Some users may want to set package lifecycle information in the package recipes and have it included in the SBOM. This can be done using the following custom variables in the package recipes:

```
LIFECYCLE_RELEASE_DATE = "2025-01-15"
LIFECYCLE_END_OF_LIFE   = "2027-01-15"
LIFECYCLE_SUPPORT_LEVEL = "Actively maintained"
```
These values will be collected and included in the SBOM for the corresponding packages.

You can also provide lifecycle information for additional packages using a CSV file referenced in ```VIGILES_EXTRA_PACKAGES```. Example CSV format:
```
product,version,license,release_date,end_of_life,level_of_support
avahi,0.6,MIT,2025-09-01,2026-01-01,Actively maintained
```

The valid values for both ```LIFECYCLE_SUPPORT_LEVEL``` and the CSV column level_of_support are: ```Actively maintained```, ```No longer maintained```, ```Not available```, ```Abandoned```.


### Specifying vulnerability report format

User can export the vulnerability report in various formats. 
To export the report set `VIGILES_EXPORT_FORMAT` to any of the below choices in local.conf
- pdf
- pdfsummary
- xlsx
- csv
- cyclonedx-vex
- cyclonedx-sbom-vex
- spdx_3-sbom-vex

```
VIGILES_EXPORT_FORMAT = "pdf"
```

If you choose to export the report in cyclonedx format, you need to specify additional details like
`VIGILES_CYCLONEDX_FORMAT`
- json [default]
- xml

`VIGILES_CYCLONEDX_VERSION`
- 1.7
- 1.6 [default]
- 1.5
- 1.4

```
VIGILES_EXPORT_FORMAT = "cyclonedx-vex"
VIGILES_CYCLONEDX_FORMAT = "xml"
VIGILES_CYCLONEDX_VERSION = "1.5"
```

### Downloading converted SBOMs

This option allows SBOMs generated in vigiles format to be converted into standard SPDX or CycloneDX formats. When enabled, the converted SBOM is downloaded to `build/tmp/deploy/images/<machine>/`.

#### Enabling SBOM Download
To enable SBOM conversion and download, add the following to local.conf
```
VIGILES_ENABLE_DOWNLOAD_SBOM = "1"
```

If enabled, it will download a CycloneDX 1.6 json format SBOM. To specify the spec, format and version of the SBOM, refer below:

#### Specifying path to vigiles binary
If `VIGILES_BIN_PATH` variable is set, meta-timesys uses the specified binary to communicate with the Vigiles server and download the SBOM.
If it is not set, meta-timesys automatically installs [vigiles-cli](https://github.com/TimesysGit/vigiles-cli) into the native sysroot using the vigiles-cli-native recipe and uses it for SBOM downloads by default.

**Note:** Using the latest version of vigiles-cli is recommended. However, if you need to use an older version, ensure it is v1.0.3 or higher.

Path can be specified as below in local.conf

```
VIGILES_BIN_PATH = "/usr/local/bin/vigiles"
```

#### Selecting SBOM Download Options
Use `VIGILES_DOWNLOAD_SBOM_SPEC` to select the target SBOM specification:
* `cyclonedx` [default], `spdx`, and `spdx-lite`

Use `VIGILES_DOWNLOAD_SBOM_VERSION` and `VIGILES_DOWNLOAD_SBOM_FORMAT` to specify the output version and file format.

Supported options are:

* SBOM versions for `cyclonedx`: `1.7`, `1.6` [default], `1.5`, `1.4`, `1.3`, `1.2`, and `1.1`
* SBOM file types for `cyclonedx`: `json` [default] and `xml`
* SBOM versions for `spdx` and `spdx-lite`: `3.0.1`, `2.3`, and `2.2`
* SBOM file types for `spdx` and `spdx-lite`:
  * `3.0.1`: `json-ld`
  * `2.3` and `2.2`: `tag`, `json`, `xlsx`, `xls`, `rdfxml`, `yaml`, `xml`

For example, to download an SPDX 2.3 SBOM in tag format:
```
VIGILES_DOWNLOAD_SBOM_SPEC = "spdx"
VIGILES_DOWNLOAD_SBOM_VERSION = "2.3"
VIGILES_DOWNLOAD_SBOM_FORMAT = "tag"
```


### Queue SBOM Upload and Report Generation

The Vigiles server supports asynchronous SBOM uploads and vulnerability report generation. To submit the
SBOM upload and report-generation jobs without waiting for them to finish, use the
following option:

```
VIGILES_QUEUE_JOBS = '1'
```

Vigiles prints a message confirming that the jobs were submitted and does not wait for them to finish. No report is generated locally.


### Background Job Timeout

When **Queue SBOM Upload and Report Generation** is disabled, Vigiles waits for the
asynchronous SBOM-upload or report-generation job to finish. To configure the maximum wait time, set:

```
VIGILES_JOB_TIMEOUT_SECONDS = '600'
```

The default wait time is 10 minutes. This timeout does not apply when **Queue SBOM
Upload and Report Generation** is enabled because Vigiles exits immediately after the jobs are submitted.


Maintenance
===========

The Vigiles CVE Scanner and meta-timesys are maintained by [The Lynx Security team](mailto:vigiles@timesys.com).

For Updates, Support and More Information, please see:
[Vigiles Website](https://www.lynx.com/solutions/vulnerability-mitigation-management)
and
[meta-timesys @ GitHub](https://github.com/TimesysGit/meta-timesys)
