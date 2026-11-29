'use strict';

// SQL text inside string literals, shared by the "SQL built from values" rules.
// SQL keywords can be any case (select * from users), but English text ("Select
// a file from the list", "Delete from favorites") must not be read as SQL:
// - keywords in upper case: the loose form used so far (SELECT ... FROM, INSERT
//   INTO, UPDATE t SET, DELETE FROM)
// - any other case: the statement also has to look like SQL: select *, a column
//   list or a function, a table name followed by a clause (where, join, order
//   by...) or by the end of the string (table name concatenated), update t set
//   col =, insert into t ( or values

/** A word in any case: ci('from') is [Ff][Rr][Oo][Mm]. */
const ci = (word) => word.replace(/[a-z]/gi, (c) => `[${c.toUpperCase()}${c.toLowerCase()}]`);

const NAME = String.raw`[\w.\x60[\]]+`;
const CLAUSE = `(?:${['where', 'join', 'inner', 'left', 'right', 'order', 'group', 'limit', 'having', 'union', 'offset'].map(ci).join('|')})\\b`;

/**
 * Start of a SQL statement inside a string delimited by `quote` (a character
 * class body such as '"' or "'" or '"\'`').
 */
function sqlStatement(quote) {
  const endOfString = `(?=\\s*[${quote}])`;
  const anyCase = [
    `${ci('select')}\\s+(?:${ci('distinct')}\\s+)?(?:\\*|${ci('count')}\\s*\\(|${ci('top')}\\s+\\d|[\\w.]+\\s*,|[\\w.]+(?:\\s+${ci('as')}\\s+\\w+)?\\s+${ci('from')}\\s+${NAME}\\s+${CLAUSE}|[\\w.]+\\s+${ci('from')}\\s*${endOfString})`,
    `${ci('insert')}\\s+${ci('into')}\\s+(?:${NAME}\\s*(?:\\(|${ci('values')}\\b|${ci('select')}\\b)|${endOfString})`,
    `${ci('update')}\\s+${NAME}\\s+${ci('set')}\\s+[\\w.\\x60[\\]]+\\s*=`,
    `${ci('delete')}\\s+${ci('from')}\\s+(?:${NAME}\\s+${ci('where')}\\b|${endOfString})`,
    `${ci('delete')}\\s+${ci('from')}\\s*${endOfString}`
  ].join('|');
  return `(?:SELECT\\b[^${quote}\\n]{0,200}?\\bFROM\\b|INSERT\\s+INTO\\b|UPDATE\\s+${NAME}\\s+SET\\b|DELETE\\s+FROM\\b|${anyCase})`;
}

/** SQL keywords in any case, for places where the string is known to be SQL (the argument of a query API). */
const anyCaseWords = (words) => `(?:${words.map((w) => w.split(/\s+/).map(ci).join('\\s+')).join('|')})`;

module.exports = { sqlStatement, anyCaseWords, ci };
