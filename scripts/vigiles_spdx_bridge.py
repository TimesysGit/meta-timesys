#!/usr/bin/env python3

# SPDX-License-Identifier: MIT

###########################################################################
#
# scripts/vigiles_spdx_bridge.py - JSON stdin/stdout bridge to the customer-provided SPDX parser environment.
#
# Copyright (C) 2026 Lynx Software Technologies, Inc. All rights reserved.
#
# This source is released under the MIT License.
#
###########################################################################


import json
import os
import sys


def main():
    request = json.load(sys.stdin)
    if sys.version_info < (3, 9):
        message = "Python runtime 3.9 or above was not found; skipping external SPDX merge."
        result = {
            "manifest": request["manifest"],
            "warnings": [message], "failures": [message],
            "summary": "External SPDX merge skipped: incompatible Python runtime.",
        }
    else:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "lib"))
        # Third-party parsers can print diagnostics; reserve stdout for JSON.
        import contextlib
        with contextlib.redirect_stdout(sys.stderr):
            from tsmeta.spdx import import_sboms
            result = import_sboms(request)
    json.dump(result, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
