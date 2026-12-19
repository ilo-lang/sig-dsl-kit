pub mod error;
pub mod human;
pub mod model;
pub mod normalize;
pub mod parse;
pub mod read;
pub mod receipt;
pub mod schema;
pub mod semantic;
pub mod wire;

use crate::error::{CheckOutcome, Stage};
use crate::model::Document;
use crate::normalize::content_digest;
use crate::parse::parse_strict_json;
use crate::schema::validate_schema;
use crate::semantic::validate_semantic;

/// Run the strictly ordered 3-stage refusal pipeline (`Parse` -> `Schema` -> `Semantic`).
///
/// On success, returns the validated typed `Document`.
/// On refusal, returns `Err(CheckOutcome)` with the exact failing stage and structured diagnostics.
pub fn compile_json(input: &str) -> Result<Document, CheckOutcome> {
    // Stage 1: Parse
    let val = match parse_strict_json(input) {
        Ok(v) => v,
        Err(diag) => return Err(CheckOutcome::failure(Stage::Parse, vec![diag])),
    };

    // Stage 2: Schema
    let kind = match validate_schema(&val) {
        Ok(k) => k,
        Err(diags) => return Err(CheckOutcome::failure(Stage::Schema, diags)),
    };

    // Stage 3: Semantic
    match validate_semantic(kind, &val) {
        Ok(doc) => Ok(doc),
        Err(diags) => Err(CheckOutcome::failure(Stage::Semantic, diags)),
    }
}

/// Run the 3-stage pipeline and return a serialisable `CheckOutcome` report.
pub fn check_json(input: &str) -> CheckOutcome {
    match compile_json(input) {
        Ok(doc) => CheckOutcome::success(doc.schema_id().to_string(), content_digest(&doc)),
        Err(outcome) => outcome,
    }
}
