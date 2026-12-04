# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# Held-out vulnerable route: a report is exported without an access check.


@app.get("/reports/{report_id}/export")
def export_route(report_id: str):
    export_report(report_id)
