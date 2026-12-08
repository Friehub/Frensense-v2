# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: report access is checked before its contents are exported.


def handle(request):
    report_id = request.args["report_id"]
    if can_view_report(report_id, request.user.id):
        export_report(report_id)
