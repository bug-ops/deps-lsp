//! #2540 acceptance: Ruby multi-line literals (quoted strings, percent literals, backticks,
//! interpolation, char literals, comments, and UTF-8 boundaries) are tokenized across lines so
//! non-code text is neither parsed nor rewritten while real `gem` lines after literals or inside
//! `%w[...]` are preserved.

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::ParseResult;

fn parsed_gems(gemfile: &str) -> Vec<String> {
    let uri = url::Url::parse("file:///project/Gemfile").expect("uri");
    let result = deps_bundler::parse_gemfile(gemfile, &uri).expect("parse Gemfile");
    result
        .dependencies()
        .into_iter()
        .map(|dep| dep.name().as_str().to_owned())
        .collect()
}

#[test]
fn bare_call_multiline_string_masks_interior_gem_line() {
    let gemfile = "source \"https://rubygems.org\"\nputs \"\n  gem 'rack', '1.0.0'\n\"\ngem 'rails', '7.0.0'\n";
    assert_eq!(parsed_gems(gemfile), vec!["rails"]);
}

#[test]
fn multiline_string_after_question_mark_in_index_masks_interior_gem_line() {
    let gemfile = "source \"https://rubygems.org\"\nx = ENV[\"CI?\"] || \"\n  gem 'rack', '1.0.0'\n\"\ngem 'rails', '7.0.0'\n";
    assert_eq!(parsed_gems(gemfile), vec!["rails"]);
}

#[test]
fn quote_inside_percent_word_array_does_not_hide_following_gem() {
    let gemfile = "source \"https://rubygems.org\"\nWORDS = %w[\n  a, 'b\n]\ngem \"rails\", \"7.0.0\"\nputs ' '\n";
    assert_eq!(parsed_gems(gemfile), vec!["rails"]);
}

#[test]
fn percent_literals_and_backticks_mask_interior_lines_while_modulo_does_not() {
    let percent_q = "source \"https://rubygems.org\"\nputs %Q(\n  gem 'fake', '1.0.0'\n)\ngem 'rack', '1.0.0'\n";
    assert_eq!(parsed_gems(percent_q), vec!["rack"]);

    let percent_s =
        "source \"https://rubygems.org\"\nx = %s(\n  gem 'fake', '1.0.0'\n)\ngem 'rack', '1.0.0'\n";
    assert_eq!(parsed_gems(percent_s), vec!["rack"]);

    let backtick =
        "source \"https://rubygems.org\"\nputs `\n  gem 'fake', '1.0.0'\n`\ngem 'rack', '1.0.0'\n";
    assert_eq!(parsed_gems(backtick), vec!["rack"]);

    let modulo = "source \"https://rubygems.org\"\nx = a % 2\ngem 'rack', '1.0.0'\n";
    assert_eq!(parsed_gems(modulo), vec!["rack"]);
}

#[test]
fn char_literals_and_bare_hash_inside_string_and_utf8_do_not_mis_tokenize() {
    let char_ternary =
        "source \"https://rubygems.org\"\nx = cond ? ?' : ?\"\ngem 'rack', '1.0.0'\n";
    assert_eq!(parsed_gems(char_ternary), vec!["rack"]);

    let bare_hash_and_utf8 = "source \"https://rubygems.org\"\nputs \"héllo 🚀 # not a comment\n  gem 'fake', '1.0.0'\n\"\ngem 'rack', '1.0.0'\n";
    assert_eq!(parsed_gems(bare_hash_and_utf8), vec!["rack"]);

    let interpolated = "source \"https://rubygems.org\"\nputs \"start #{\n  'nested'\n}\n  gem 'fake', '1.0.0'\n\"\ngem 'rack', '1.0.0'\n";
    assert_eq!(parsed_gems(interpolated), vec!["rack"]);
}
