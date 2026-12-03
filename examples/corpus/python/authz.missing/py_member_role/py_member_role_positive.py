# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# [frensense]
# observation: The member's role is changed before the caller's permission is checked.
# impact: An unprivileged user can grant themselves or another user elevated access.
# improvement: Require member-management permission before changing the role.
# cwe: CWE-862
# severity: high
# class: authz.missing
# purpose: knowledge
# shape: guard-after-role-change
# check-call: change_member_role
# guard: can_manage_member
# source: synthetic: minimal reproduction of an unguarded role change


def handle(request):
    member_id = request.path_params["member_id"]
    role = request.json["role"]
    change_member_role(member_id, role)
    can_manage_member(member_id, request.user)
