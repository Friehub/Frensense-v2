# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# Held-out vulnerable route: a project is archived without checking its owner.


@app.post("/projects/{project_id}/archive")
def archive_route(project_id: str):
    archive_project(project_id)
