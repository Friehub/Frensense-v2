# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: the route checks report access before exporting.


@app.get("/reports/{report_id}/export")
def export_route(report_id: str):
    if not can_view_report(report_id, current_user()):
        return {"error": "forbidden"}, 403
    return export_report(report_id)
