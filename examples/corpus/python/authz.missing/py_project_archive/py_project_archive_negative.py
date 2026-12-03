# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: the project is archived only when the caller owns it.


def handle(request):
    project_id = request.json["project_id"]
    if owns_project(project_id, request.user.id):
        archive_project(project_id)
