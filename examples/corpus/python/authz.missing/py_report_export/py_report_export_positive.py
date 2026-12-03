# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# [frensense]
# observation: The report is exported before the caller's access is checked.
# impact: Private reports can be disclosed to users who do not have permission to view them.
# improvement: Confirm report access before exporting its contents.
# cwe: CWE-862
# severity: high
# class: authz.missing
# purpose: knowledge
# shape: guard-after-report-export
# check-call: export_report
# guard: can_view_report
# source: synthetic: minimal reproduction of an unguarded report export


def handle(request):
    report_id = request.args["report_id"]
    export_report(report_id)
    can_view_report(report_id, request.user.id)
