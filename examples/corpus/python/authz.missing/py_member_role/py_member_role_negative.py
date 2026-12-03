# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: only callers with member-management permission can change a role.


def handle(request):
    member_id = request.path_params["member_id"]
    role = request.json["role"]
    if can_manage_member(member_id, request.user):
        change_member_role(member_id, role)
