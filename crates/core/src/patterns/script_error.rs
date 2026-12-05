//! Script errors: one group per file and line and masked message; console errors (no file)
//! by masked message and masked expression.

use crate::logs::ScriptError;

use super::grouper::MINED_BYTES;
use super::index::cut;
use super::mask::{MaskedToken, mask};

/// What makes two script errors the same group.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    file: Option<(String, u32)>,
    /// The message's masked tokens, joined with a space.
    message: String,
    /// The expression's masked tokens; empty when there is a file.
    expression: String,
}

impl Key {
    /// `<message> (<file>, line <n>)`, or `<message>: <expression>` without a file.
    pub(crate) fn template(&self) -> String {
        match &self.file {
            Some((file, line)) => format!("{} ({file}, line {line})", self.message),
            None => format!("{}: {}", self.message, self.expression),
        }
    }

    /// An estimate of the memory held.
    pub(crate) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.file.as_ref().map_or(0, |(f, _)| f.capacity())
            + self.message.capacity()
            + self.expression.capacity()
    }
}

/// The key of `error` and its placeholder values: the message's, then (console errors) the
/// expression's, so there is one value per `<*>` of the template. The file, message and
/// expression are each cut to [`MINED_BYTES`] first, so the key stays small.
pub(crate) fn key(error: &ScriptError) -> (Key, Vec<String>) {
    let message = mask(cut(&error.message, MINED_BYTES));
    let message_template = joined(&message);
    let mut values: Vec<String> = message.into_iter().flat_map(|t| t.values).collect();
    let (file, expression) = if let (Some(file), Some(line)) = (&error.file, error.line) {
        (
            Some((cut(file, MINED_BYTES).to_owned(), line)),
            String::new(),
        )
    } else {
        let expression = mask(cut(&error.expression, MINED_BYTES));
        let template = joined(&expression);
        values.extend(expression.into_iter().flat_map(|t| t.values));
        (None, template)
    };
    let key = Key {
        file,
        message: message_template,
        expression,
    };
    (key, values)
}

fn joined(tokens: &[MaskedToken]) -> String {
    let mut out = String::new();
    for (i, t) in tokens.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&t.template);
    }
    out
}
