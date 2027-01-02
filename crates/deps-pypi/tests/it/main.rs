//! Integration tests of `deps-pypi`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_dev_releases;
mod acceptance_not_found_label;
mod acceptance_not_found_label_holdout;
mod acceptance_poetry_requirement_shapes;
mod acceptance_pyproject_invalid_budget;
mod acceptance_wrong_section_invalid_budget;
mod dependency_kind_acceptance;
mod in_use_alternatives;
mod native_cooldown_uv;
mod native_cooldown_uv_index;
mod native_cooldown_uv_scope;
mod pdm_pipfile_lockfile;
mod pipfile_lockfile_edge_cases;
mod poetry_multi_constraint_osv;
mod poetry_union_is_not_rewritten;
