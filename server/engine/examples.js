'use strict';

// Example snippets: one realistic vulnerable snippet per language for the "Load
// example" dropdown in the Scanner tab. They come from (or match) the
// gap-hunting corpus in test/gap-hunting-corpus.js, and test/engine-check.js
// makes sure each one produces a finding, since an example that loads and then
// shows nothing would be a bad first impression. Most are SQL injection so
// comparing languages side by side compares like with like (C and shell get
// their own classic bugs).
module.exports = [
  {
    id: 'javascript',
    label: 'JavaScript: SQL Injection (Express)',
    filename: 'search.js',
    language: 'javascript',
    code: `const express = require("express");
const app = express();

app.get("/search", (req, res) => {
  const id = req.query.id;
  db.query(\`SELECT * FROM users WHERE id=\${id}\`, (err, rows) => {
    res.json(rows);
  });
});

app.listen(3000);
`
  },
  {
    id: 'typescript',
    label: 'TypeScript: SQL Injection (Express)',
    filename: 'search.ts',
    language: 'typescript',
    code: `import express, { Request, Response } from "express";
const app = express();

app.get("/search", (req: Request, res: Response) => {
  const id = req.query.id;
  db.query(\`SELECT * FROM users WHERE id=\${id}\`).then((rows) => res.json(rows));
});
`
  },
  {
    id: 'python',
    label: 'Python: SQL Injection (Flask)',
    filename: 'app.py',
    language: 'python',
    code: `from flask import Flask, request

app = Flask(__name__)

@app.route("/user")
def user():
    uid = request.args.get("id")
    cur.execute(f"SELECT * FROM users WHERE id={uid}")
    return cur.fetchall()
`
  },
  {
    id: 'php',
    label: 'PHP: SQL Injection',
    filename: 'search.php',
    language: 'php',
    code: `<?php
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id=" . $id);
?>
`
  },
  {
    id: 'java',
    label: 'Java: SQL Injection (Statement)',
    filename: 'UserDao.java',
    language: 'java',
    code: `public User getUser(HttpServletRequest request) throws SQLException {
    Statement st = connection.createStatement();
    String id = request.getParameter("id");
    ResultSet rs = st.executeQuery("SELECT * FROM users WHERE id=" + id);
    return mapUser(rs);
}
`
  },
  {
    id: 'csharp',
    label: 'C#: SQL Injection (SqlCommand)',
    filename: 'UserRepository.cs',
    language: 'csharp',
    code: `public User GetUser(HttpRequest request) {
    string id = request.QueryString["id"];
    var cmd = new SqlCommand("SELECT * FROM Users WHERE Id=" + id, connection);
    return Map(cmd.ExecuteReader());
}
`
  },
  {
    id: 'go',
    label: 'Go: SQL Injection (fmt.Sprintf)',
    filename: 'handler.go',
    language: 'go',
    code: `func searchHandler(w http.ResponseWriter, r *http.Request) {
    id := r.URL.Query().Get("id")
    rows, _ := db.Query(fmt.Sprintf("SELECT * FROM users WHERE id=%s", id))
    respondJSON(w, rows)
}
`
  },
  {
    id: 'ruby',
    label: 'Ruby: SQL Injection (ActiveRecord)',
    filename: 'users_controller.rb',
    language: 'ruby',
    code: `class UsersController < ApplicationController
  def search
    name = params[:name]
    @users = User.where("name = '#{name}'")
  end
end
`
  },
  {
    id: 'c_cpp',
    label: 'C: Buffer Overflow (strcpy)',
    filename: 'handler.c',
    language: 'c_cpp',
    code: `void handle_input(char *user_data) {
    char buffer[64];
    strcpy(buffer, user_data);
    process(buffer);
}
`
  },
  {
    id: 'kotlin',
    label: 'Kotlin: SQL Injection (rawQuery)',
    filename: 'UserDao.kt',
    language: 'kotlin',
    code: `fun getUser(db: SQLiteDatabase, userId: String): Cursor {
    return db.rawQuery("SELECT * FROM users WHERE id=" + userId, null)
}
`
  },
  {
    id: 'swift',
    label: 'Swift: SQL Injection (sqlite3_exec)',
    filename: 'UserStore.swift',
    language: 'swift',
    code: `func findUser(name: String) {
    let query = "SELECT * FROM users WHERE name='" + name + "'"
    sqlite3_exec(db, query, nil, nil, nil)
}
`
  },
  {
    id: 'rust',
    label: 'Rust: SQL Injection (format! + query)',
    filename: 'handler.rs',
    language: 'rust',
    code: `async fn get_user(q: web::Query<Search>, db: web::Data<PgPool>) -> impl Responder {
    let sql = format!("SELECT * FROM users WHERE id={}", q.id);
    let row = db.query(&sql).await.unwrap();
    HttpResponse::Ok().json(row)
}
`
  },
  {
    id: 'sql',
    label: 'SQL: Dynamic SQL (EXEC)',
    filename: 'get_user.sql',
    language: 'sql',
    code: `CREATE PROCEDURE GetUser(@id NVARCHAR(50))
AS
BEGIN
    DECLARE @sql NVARCHAR(200);
    SET @sql = 'SELECT * FROM Users WHERE Id=' + @id;
    EXEC(@sql);
END
`
  },
  {
    id: 'shell',
    label: 'Shell: Remote Script Execution',
    filename: 'setup.sh',
    language: 'shell',
    code: `#!/bin/bash
# One-line "quick install" script: a very common but risky pattern.
curl -fsSL https://get.example.com/install.sh | bash

# Also vulnerable: a variable interpolated straight into a command.
rm $TARGET_DIR
`
  }
];
