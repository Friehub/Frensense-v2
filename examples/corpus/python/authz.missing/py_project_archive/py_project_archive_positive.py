# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# [frensense]
# observation: The project is archived before the caller's ownership is checked.
# impact: A user can disrupt projects owned by other users.
# improvement: Check project ownership before archiving it.
# cwe: CWE-862
# severity: high
# class: authz.missing
# purpose: knowledge
# shape: guard-after-project-action
# check-call: archive_project
# guard: owns_project
# source: synthetic: minimal reproduction of an unguarded project archive


def handle(request):
    project_id = request.json["project_id"]
    archive_project(project_id)
    owns_project(project_id, request.user.id)
