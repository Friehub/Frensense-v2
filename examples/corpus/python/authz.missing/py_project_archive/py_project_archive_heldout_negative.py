# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: the route confirms ownership before archiving the project.


@app.post("/projects/{project_id}/archive")
def archive_route(project_id: str):
    if not owns_project(project_id, current_user()):
        return {"error": "forbidden"}, 403
    return archive_project(project_id)
