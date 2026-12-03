# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# Held-out vulnerable route: the privileged role update is missing its permission check.


@app.post("/members/{member_id}/role")
def update_role(member_id: str, role: str):
    change_member_role(member_id, role)
