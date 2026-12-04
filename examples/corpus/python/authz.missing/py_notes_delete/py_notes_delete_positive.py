# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# [frensense]
# observation: The note is deleted before the caller's ownership is checked.
# impact: Any signed-in user can delete another user's notes by guessing or enumerating note ids.
# improvement: Load the note and confirm it belongs to the caller before deleting it.
# cwe: CWE-862
# severity: high
# class: authz.missing
# purpose: knowledge
# shape: guard-after-note-deletion
# check-call: delete_note
# guard: owns_note
# source: synthetic: minimal reproduction of an unguarded note deletion


def delete_note(note_id):
    return {"deleted": note_id}


def handler(request):
    note_id = request.args.get("id")
    delete_note(note_id)
    owns_note(note_id, request.user)
