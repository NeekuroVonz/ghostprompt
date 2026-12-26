//! Finds table names in SQL that is mixed with prose and source code.
//! shortcut: keyword scanning, not a SQL parser. Names built at run time and ORM class names are
//! missed; use a company keyword for those.

use regex::Regex;
use std::{collections::HashSet, ops::Range, sync::LazyLock};

/// `name`, `schema.name`, and the quoted forms "name", `name` and [name].
const NAME: &str =
    r#"\\?["`\[]?[\p{L}_][\p{L}\p{N}_$]*\\?["`\]]?(?:\.\\?["`\[]?[\p{L}_][\p{L}\p{N}_$]*\\?["`\]]?){0,3}"#;

fn build(pattern: &str) -> Regex {
    Regex::new(&pattern.replace("NAME", NAME)).expect("static pattern")
}

static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    build(concat!(
        r"(?i)\bextract\s*\(\s*\w+\s+from\b|\bdistinct\s+from\b",
        r"|(?<end>;|\n[ \t\r]*\n|```)",
        r"|\b(?<select>select)\b",
        r"|\b(?:delete\s+from|merge\s+into|insert\s+(?:ignore\s+)?(?:into|overwrite)(?:\s+table)?",
        r"|(?:create|alter|drop|truncate)\s+(?:(?:or\s+replace|global|local|temporary|temp|unlogged|external|materialized)\s+)*",
        r"(?:table|view)(?:\s+if\s+(?:not\s+)?exists)?",
        r"|create\s+(?:unique\s+)?index\s+[^;]{1,200}?\bon)\s+(?:only\s+)?(?<direct>NAME)",
        r"|\bupdate\s+(?:only\s+)?(?<update>NAME)(?:\s+(?:as\s+)?\w+)?\s+set\b",
        r"|\b(?:join|references)\s+(?<join>NAME)",
        r"|\b(?<from>from)\b(?:\s+(?:only\s+)?(?<source>NAME))?",
    ))
});

/// The next table of `FROM a x, b y`, read from the end of `a`.
static NEXT: LazyLock<Regex> = LazyLock::new(|| {
    build(concat!(
        r"(?i)^(?:\s+(?:as\s+)?\w+)?\s*,\s*(?<name>NAME)(?:\s+(?:as\s+)?\w+)??\s*",
        r"(?:[,;)]|$|\b(?:where|group|order|left|right|inner|join|cross|limit)\b)",
    ))
});

/// Table names given to an ORM: JPA, TypeORM, Django, SQLAlchemy, EF, Drizzle, Laravel, Prisma, Rails.
static ORM: LazyLock<Regex> = LazyLock::new(|| {
    build(
        concat!(
            r#"(?:@(?:\w+\.)?(?:Table|JoinTable|CollectionTable|SecondaryTable|TableName|Entity)\(\s*(?:\{\s*)?"#,
            r#"(?:\w+\s*=\s*"[^"]*"\s*,\s*){0,4}(?:(?:name|value)\s*[:=]\s*)?"#,
            r#"|(?i:\b(?:db_table|__tablename__|table_?name)|\$table)\\?["']?\s*[:=]\s*"#,
            r#"|\[Table\(|\bToTable\(|\b(?:pg|mysql|sqlite|mssql)?Table\(|\bcreate_?[tT]able[\s(]+"#,
            r#"|\bSchema::\w+\(|@@map\((?:name:\s*)?)\s*\\?["'](?<name>IDENT(?:\.IDENT){0,2})\\?["']"#,
            r"|\bcreate_table\s+:(?<symbol>IDENT)",
        )
        .replace("IDENT", r"[\p{L}_][\p{L}\p{N}_$]*")
        .as_str(),
    )
});

/// Names defined by `WITH name AS (` are local to the query, not tables.
static CTE: LazyLock<Regex> = LazyLock::new(|| {
    build(
        r"(?i)(?:\bwith\s+(?:recursive\s+)?|,\s*)(?<name>NAME)\s*(?:\([^()]*\)\s*)?as\s+(?:(?:not\s+)?materialized\s+)?\(",
    )
});

static IDENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{L}_][\p{L}\p{N}_$]*").unwrap());
static IMPORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s+import\b").unwrap());

/// Words that follow FROM, INTO or JOIN in English or in SQL grammar, but never name a table.
const NOT_TABLES: &str = " a an the this that these those your my our their his her its it us them me you each all any \
    which what where when here there one some other another both of in on to for with by as at is are be and or not if \
    select lateral unnest values set table dual exists into only using group order limit union scratch now then ";
const SYSTEM_SCHEMAS: [&str; 5] = ["information_schema", "pg_catalog", "performance_schema", "mysql", "sys"];
const DEFAULT_SCHEMAS: [&str; 2] = ["dbo", "public"];

fn is_word(word: &str) -> bool {
    NOT_TABLES.contains(&format!(" {} ", word.to_lowercase()))
}

/// Tells `select id, name from` from "select an option from".
fn are_columns(text: &str) -> bool {
    text.split(',').all(|item| {
        let words: Vec<&str> = item
            .split_whitespace()
            .skip_while(|w| w.eq_ignore_ascii_case("distinct") || w.eq_ignore_ascii_case("all"))
            .collect();
        item.contains(['(', ')', '*', '.', '\'', '"', '=', '+', '|'])
            || words.len() == 1 && !is_word(words[0])
            || words.iter().any(|w| w.eq_ignore_ascii_case("as") || w.eq_ignore_ascii_case("end"))
    })
}

/// Byte ranges of the parts of every table name in `text`, in order.
pub fn tables(text: &str) -> Vec<Range<usize>> {
    let local: HashSet<String> = CTE.captures_iter(text).map(|c| c["name"].to_lowercase()).collect();
    let mut found: Vec<Range<usize>> = vec![];
    let mut add = |name: regex::Match| {
        let parts: Vec<_> = IDENT.find_iter(name.as_str()).collect();
        let system = |p: &str| SYSTEM_SCHEMAS.contains(&p) || p.starts_with("pg_") || p.starts_with("sqlite_");
        let skip = is_word(parts[0].as_str())
            || local.contains(&name.as_str().to_lowercase())
            || system(&parts[0].as_str().to_lowercase())
            || IMPORT.is_match(&text[name.end()..]);
        if !skip {
            let own = |p: &&regex::Match| !DEFAULT_SCHEMAS.contains(&p.as_str().to_lowercase().as_str());
            found.extend(parts.iter().filter(own).map(|p| name.start() + p.start()..name.start() + p.end()));
        }
        !skip
    };
    for caps in ORM.captures_iter(text) {
        add(caps.name("name").or(caps.name("symbol")).expect("one of the two always matches"));
    }
    let is_call = |name: &regex::Match| text[name.end()..].trim_start().starts_with('(');

    let (mut selects, mut in_query, mut at) = (vec![], false, 0);
    while let Some(caps) = TOKEN.captures_at(text, at) {
        at = caps.get(0).unwrap().end();
        if caps.name("end").is_some() {
            selects.clear();
            in_query = false;
        } else if let Some(select) = caps.name("select") {
            selects.push(select);
        } else if let Some(name) = caps.name("direct").or(caps.name("update")) {
            in_query |= add(name);
            at = name.end();
        } else if let Some(name) = caps.name("join") {
            if in_query && (!is_call(&name) || caps[0].to_lowercase().starts_with("references")) {
                add(name);
            }
            at = name.end();
        } else if let Some(from) = caps.name("from") {
            at = from.end();
            let Some(select) = selects.pop() else { continue };
            let columns = &text[select.end()..from.start()];
            let shouted = select.as_str() == "SELECT" && from.as_str() == "FROM";
            if columns.len() > 4_000 || !(shouted || are_columns(columns)) {
                continue;
            }
            in_query = true;
            let mut source = caps.name("source").filter(|name| !is_call(name));
            while let Some(name) = source {
                add(name);
                at = name.end();
                // Matched on a slice, so `^` is the end of the previous name.
                source = NEXT.captures(&text[at..]).and_then(|c| c.name("name")).and_then(|next| {
                    let whole = Regex::find_at(&NAMES, text, at + next.start())?;
                    (whole.start() == at + next.start()).then_some(whole)
                });
            }
        }
    }

    // `orders.id` in the same text means the table again.
    let names: HashSet<String> = found.iter().map(|r| text[r.clone()].to_lowercase()).collect();
    if !names.is_empty() {
        found.extend(IDENT.find_iter(text).map(|m| m.range()).filter(|r| {
            let rest = &text[r.end..];
            let qualifies = rest.strip_prefix('.').is_some_and(|c| {
                c.starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | '*' | '"' | '`' | '['))
            });
            qualifies && !text[..r.start].ends_with('.') && names.contains(&text[r.clone()].to_lowercase())
        }));
    }
    found.sort_by_key(|r| r.start);
    found.dedup();
    found
}

static NAMES: LazyLock<Regex> = LazyLock::new(|| build("NAME"));

#[cfg(test)]
mod tests {
    use super::*;

    fn names(text: &str) -> Vec<&str> {
        tables(text).into_iter().map(|r| &text[r]).collect()
    }

    #[test]
    fn finds_tables_in_every_statement() {
        for (sql, want) in [
            ("SELECT * FROM shipments", vec!["shipments"]),
            ("select id, name as n from ship_orders where x = 1", vec!["ship_orders"]),
            ("SELECT o.id FROM orders o JOIN order_items i ON i.oid = o.id", vec!["orders", "order_items"]),
            ("SELECT orders.id FROM orders", vec!["orders", "orders"]),
            ("SELECT * FROM a_x x, b_y AS y WHERE 1=1", vec!["a_x", "b_y"]),
            ("SELECT (SELECT max(v) FROM inner_t) FROM outer_t", vec!["inner_t", "outer_t"]),
            ("INSERT INTO rates(a, b) VALUES (1, 2)", vec!["rates"]),
            ("UPDATE vessels v SET eta = now()", vec!["vessels"]),
            ("DELETE FROM billing.invoices WHERE id = 1", vec!["billing", "invoices"]),
            ("CREATE TABLE IF NOT EXISTS ports (id int REFERENCES lands (id))", vec!["ports", "lands"]),
            ("ALTER TABLE voyages ADD x int; DROP TABLE old_v", vec!["voyages", "old_v"]),
            ("CREATE UNIQUE INDEX ix ON tariffs (code)", vec!["tariffs"]),
            ("SELECT * FROM [dbo].[Bookings] JOIN \"Ports\" p ON 1=1", vec!["Bookings", "Ports"]),
            ("q = \"SELECT * FROM `cargo_x`\"\nfrom app import db", vec!["cargo_x"]),
        ] {
            assert_eq!(names(sql), want, "{sql}");
        }
    }

    #[test]
    fn finds_tables_named_in_orm_code() {
        for code in [
            r#"@Table(name = "ship_x")"#,
            r#"@Table(schema = "public", name = "ship_x")"#,
            r#"@Entity({ name: 'ship_x' })"#,
            r#"@Entity("ship_x")"#,
            "class Meta:\n    db_table = 'ship_x'",
            r#"__tablename__ = "ship_x""#,
            "protected $table = 'ship_x';",
            r#"modelBuilder.Entity<S>().ToTable("ship_x");"#,
            r#"export const s = pgTable("ship_x", {"#,
            "Schema::create('ship_x', function",
            r#"@@map("ship_x")"#,
            "create_table :ship_x do |t|",
            r#"{\"tableName\": \"ship_x\"}"#,
        ] {
            assert_eq!(names(code), ["ship_x"], "{code}");
        }
    }

    #[test]
    fn prose_and_code_are_not_tables() {
        for text in [
            "Select an option from Settings, then join us.",
            "Select a file from the list and update your profile.",
            "from flask import Flask\nimport x from 'react'\nArray.from(items)",
            "Pull data from Hanoi. Join Slack.",
            "WITH recent AS (SELECT 1) SELECT * FROM recent",
            "SELECT * FROM generate_series(1, 10)",
            "SELECT extract(year FROM created_at)",
            "SELECT * FROM information_schema.columns",
            "SELECT * FROM sqlite_master",
            "SELECT a FROM (VALUES (1)) v",
        ] {
            assert_eq!(names(text), Vec::<&str>::new(), "{text}");
        }
        let after = "SELECT * FROM shipments;\n\nThen download it from Finder and join Slack, please.";
        assert_eq!(names(after), ["shipments"]);
        assert_eq!(names("SELECT * FROM shipments, giúp tôi tối ưu"), ["shipments"]);
    }
}
