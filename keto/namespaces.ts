// Ory Keto namespaces for Lingvodoc permission system.
//
// Minimal OPL: declares the 15 subject namespaces and their relations, without
// any `permits` rewrites. Permission resolution happens via raw tuple lookups
// with client-side BatchCheck for specific+wildcard OR.
//
// See plans/2026_04_14_keto_permissions/plan.md (Chunks 1 and 3) for decisions
// and plans/2026_04_14_keto_permissions/rationale.md for reasoning.
//
// Namespace names exactly match BaseGroup.subject values (snake_case preserved)
// for 1:1 mapping with existing DB data. Relation names exactly match
// BaseGroup.action values (lowercase).
//
// Object naming in tuples:
//   - Compound:    `dictionary:393_4`  (underscore-separated client_id_object_id)
//   - Single int:  `organization:1`
//   - Wildcard:    `dictionary:__all__`  (subject_override=true grants)
//
// Subjects in tuples:
//   - Users:        `User:5`  where 5 is public.user.id
//   - Org members:  `organization:7#members`  (subject-set, future use)
//
// Organization-mediated grants (currently unused):
//   The `organization_to_group_association` table has 0 rows in production —
//   organizations are effectively unused for permission grants. The
//   `organization` namespace below declares a `members` relation for future
//   use. If org-mediated grants are re-enabled, update each resource
//   namespace's relation types from `User[]` to
//   `(User | SubjectSet<organization, "members">)[]` so subject-set tuples
//   like `dictionary:393_4#edit@organization:7#members` become valid.

import { Namespace } from "@ory/permission-namespace-types"

// Users — pure subject type, no relations of their own.
// Subjects in tuples are "User:{id}" where {id} is the bigint primary key
// from public.user.
class User implements Namespace {}

// Organizations — dual role: permission targets (approve/create/edit from
// BaseGroup.subject='organization') AND subject-set sources for group
// membership (members relation, referenced by future org-mediated grants).
class organization implements Namespace {
  related: {
    approve: User[]
    create: User[]
    edit: User[]
    members: User[]
  }
}

// ---- Resource namespaces ----
// 15 total, one per BaseGroup.subject value. Relations derived from the
// distinct (subject, action) pairs in the basegroup table.

class dictionary implements Namespace {
  related: {
    create: User[]
    delete: User[]
    edit: User[]
  }
}

class perspective implements Namespace {
  related: {
    create: User[]
    delete: User[]
    edit: User[]
  }
}

class dictionary_role implements Namespace {
  related: {
    create: User[]
    delete: User[]
    view: User[]
  }
}

class perspective_role implements Namespace {
  related: {
    create: User[]
    delete: User[]
    view: User[]
  }
}

class dictionary_status implements Namespace {
  related: {
    edit: User[]
  }
}

class perspective_status implements Namespace {
  related: {
    edit: User[]
  }
}

class approve_entities implements Namespace {
  related: {
    create: User[]
    delete: User[]
    view: User[]
  }
}

class lexical_entries_and_entities implements Namespace {
  related: {
    create: User[]
    delete: User[]
    view: User[]
  }
}

class language implements Namespace {
  related: {
    create: User[]
    delete: User[]
    edit: User[]
  }
}

class translations implements Namespace {
  related: {
    delete: User[]
    edit: User[]
  }
}

class translation_string implements Namespace {
  related: {
    create: User[]
  }
}

class edit_user implements Namespace {
  related: {
    edit: User[]
  }
}

class grant implements Namespace {
  related: {
    approve: User[]
    create: User[]
  }
}

class merge implements Namespace {
  related: {
    create: User[]
  }
}
