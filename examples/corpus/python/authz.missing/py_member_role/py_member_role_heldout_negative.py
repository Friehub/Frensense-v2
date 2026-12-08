# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: the alternate route checks member-management permission first.


@app.post("/members/{member_id}/role")
def update_role(member_id: str, role: str):
    if not can_manage_member(member_id, current_user()):
        return {"error": "forbidden"}, 403
    return change_member_role(member_id, role)
