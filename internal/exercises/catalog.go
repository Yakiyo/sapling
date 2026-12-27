// Package exercises holds the guides shown at /exercises. It is static content:
// tests run every payload written here against the live endpoints and check that
// every code snippet still exists in the file it names.
package exercises

import (
	"html/template"

	"github.com/Yakiyo/sapling/internal/db"
)

// AddrPlaceholder stands for the server's host and port inside Step.Code.
const AddrPlaceholder = "{{addr}}"

// Labels of Step.Code, naming where the student types it.
const (
	LabelConsole  = "SQL Console"
	LabelTerminal = "Terminal"
	LabelUsername = "Username"
	LabelPassword = "Password"
	LabelNickName = "NickName"
)

// Exercise is one guide.
type Exercise struct {
	Slug      string
	Task      string // "Task 2.1"
	Title     string
	Summary   string
	Route     string // endpoint shown in the task map
	OpenURL   string // page where the student does the exercise
	OpenLabel string
	NeedsVuln bool // OpenURL does not exist under --secure-only

	Goal      template.HTML
	Steps     []Step
	Hints     []template.HTML
	Solution  []Step // shown collapsed
	Checklist []template.HTML

	// Why the attack works and what stops it in the secure app.
	Vulnerable *Snippet
	Secure     *Snippet
	Compare    template.HTML
}

// Step is one instruction, optionally with text to type.
type Step struct {
	Text  template.HTML
	Label string
	Code  string
}

// Snippet is an excerpt of Sapling's own source. Lines may be skipped between
// the ones shown, but each line must exist in File, in order.
type Snippet struct {
	File string
	Code string
}

// All returns the guides in the order students should do them.
func All() []Exercise { return catalog }

// Find returns the guide with the given slug and its neighbours, which are nil
// at either end of the list.
func Find(slug string) (ex, prev, next *Exercise) {
	for i := range catalog {
		if catalog[i].Slug != slug {
			continue
		}
		if i > 0 {
			prev = &catalog[i-1]
		}
		if i < len(catalog)-1 {
			next = &catalog[i+1]
		}
		return &catalog[i], prev, next
	}
	return nil, nil, nil
}

const (
	loginAlice = `Sign in to the SEED Lab as <code>Alice</code> with password <code>seedalice</code>, then choose <strong>Edit Profile</strong>.`
	saveNick   = `Type this into <strong>NickName</strong>, leave the other fields as they are, and choose <strong>Save Profile</strong>.`
)

var (
	vulnLogin = &Snippet{File: "internal/vuln/auth.go", Code: `pwHash := db.SHA1Hex(password)
rawSQL := fmt.Sprintf(
	"SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname FROM credential WHERE name = '%s' AND Password = '%s'",
	username, pwHash,
)
rows, err := conn.QueryContext(ctx, prepared)`}

	secureLogin = &Snippet{File: "internal/secure/auth.go", Code: "const query = `SELECT ID, Name, EID, Salary, birth, ssn, PhoneNumber, Address, Email, nickname, PasswordBcrypt FROM credential WHERE Name = ? LIMIT 1`" + `
err := conn.QueryRowContext(ctx, query, username).Scan(
if err := bcrypt.CompareHashAndPassword([]byte(bcryptHash), []byte(password)); err != nil {`}

	vulnUpdate = &Snippet{File: "internal/vuln/profile.go", Code: `rawSQL = fmt.Sprintf(
	"UPDATE credential SET nickname='%s', email='%s', address='%s', PhoneNumber='%s' WHERE ID=%d",
	input.NickName, input.Email, input.Address, input.PhoneNumber, sessionUserID,
)
res, err := conn.ExecContext(ctx, prepared)`}

	secureUpdate = &Snippet{File: "internal/secure/profile.go", Code: "const query = `UPDATE credential SET nickname = ?, Email = ?, Address = ?, PhoneNumber = ? WHERE ID = ?`" + `
res, err := conn.ExecContext(ctx, query, clean.Nickname, clean.Email, clean.Address, clean.PhoneNumber, sessionUserID)`}
)

var catalog = []Exercise{
	{
		Slug: "task-1", Task: "Task 1", Title: "Get Familiar with SQL",
		Summary: "Look around the employee database and print Alice's record.",
		Route:   "/sql", OpenURL: "/sql", OpenLabel: "Open SQL Console", NeedsVuln: true,
		Goal: `Find the table that holds the employees, see which columns it has, and print everything stored about Alice.`,
		Steps: []Step{
			{Text: `Open the SQL Console and list the tables.`, Label: LabelConsole, Code: `SHOW TABLES;`},
			{Text: `Look at the columns of the employee table.`, Label: LabelConsole, Code: `DESCRIBE credential;`},
			{Text: `Write a query that returns every column, but only for Alice.`},
		},
		Hints: []template.HTML{
			`<code>SELECT *</code> returns every column.`,
			`A <code>WHERE</code> clause limits which rows come back. Text values go in single quotes.`,
		},
		Solution: []Step{
			{Text: `In the SQL Console:`, Label: LabelConsole, Code: `SELECT * FROM credential WHERE Name='Alice';`},
			{Text: `Or from a terminal, in the folder where you run Sapling:`, Label: LabelTerminal, Code: `sapling sql "SELECT * FROM credential WHERE Name='Alice';"`},
		},
		Checklist: []template.HTML{
			`Exactly one row comes back.`,
			`Her EID is <code>10000</code> and her salary is <code>20000</code>.`,
			`<code>Password</code> is 40 characters long: a SHA-1 hash, not the password itself.`,
		},
	},
	{
		Slug: "task-2-1", Task: "Task 2.1", Title: "Log In as Admin from the Web Page",
		Summary: "Get past the login form without knowing the administrator's password.",
		Route:   "/unsafe_home.php", OpenURL: "/index.html", OpenLabel: "Open SEED Lab login", NeedsVuln: true,
		Goal: `You know the administrator's username is <code>Admin</code>, but not the password. Log in anyway and read every employee's record.`,
		Steps: []Step{
			{Text: `Open the login page and sign in normally as <code>Alice</code> with password <code>seedalice</code>. Look at the query in the SQL Query Inspector below the page.`},
			{Text: `Log out. Work out which part of that query checks the password.`},
			{Text: `Type a username that makes the database ignore that part.`},
		},
		Hints: []template.HTML{
			`Your username lands between two single quotes. What happens if you type a quote yourself?`,
			`In MySQL, <code>#</code> starts a comment: the rest of the line is ignored.`,
		},
		Solution: []Step{
			{Text: `Use this username with any password, or none:`, Label: LabelUsername, Code: `Admin'#`},
		},
		Checklist: []template.HTML{
			`The page says <strong>Welcome, Admin</strong>.`,
			`All 6 employees are listed with their salaries and SSNs.`,
			`In the Inspector, the password check comes after a comment marker. (Sapling writes <code>#</code> as <code>--</code>, which is how SQLite marks a comment.)`,
		},
		Vulnerable: vulnLogin, Secure: secureLogin,
		Compare: `The vulnerable app builds the SQL text from your input, so a quote in the username ends the string early. The secure app sends the username separately for the <code>?</code>, so it is only ever compared as a name, and checks the password in Go afterwards.`,
	},
	{
		Slug: "task-2-2", Task: "Task 2.2", Title: "Log In as Admin from the Command Line",
		Summary: "Repeat the login attack with curl instead of a browser.",
		Route:   "/unsafe_home.php", OpenURL: "/index.html", OpenLabel: "Open SEED Lab login", NeedsVuln: true,
		Goal: `Do Task 2.1 again without the web page, by sending the request yourself with <code>curl</code>.`,
		Steps: []Step{
			{Text: `Sign in through the login page once and look at the address bar: the form sends <code>username</code> and <code>Password</code> in the URL.`},
			{Text: `Send a normal login from a terminal to see what comes back.`, Label: LabelTerminal, Code: `curl "http://{{addr}}/unsafe_home.php?username=Alice&Password=seedalice"`},
			{Text: `Now send the attack. Some characters have a special meaning in a URL and must be encoded.`},
		},
		Hints: []template.HTML{
			`Everything after <code>#</code> in a URL is never sent to the server, so it must be encoded.`,
			`A single quote is <code>%27</code>, <code>#</code> is <code>%23</code>, and a space is <code>%20</code>.`,
			`Keep the URL in double quotes, or the terminal treats <code>&amp;</code> as its own command. In Windows PowerShell, type <code>curl.exe</code> instead of <code>curl</code>.`,
		},
		Solution: []Step{
			{Text: `Run:`, Label: LabelTerminal, Code: `curl "http://{{addr}}/unsafe_home.php?username=Admin%27%23&Password="`},
		},
		Checklist: []template.HTML{
			`The HTML in your terminal contains <code>Welcome, Admin</code>.`,
			`It contains all 6 employees, from Alice to Admin.`,
		},
		Vulnerable: vulnLogin, Secure: secureLogin,
		Compare: `Checks in the web page would not help, because <code>curl</code> never loads the page. The fix has to be on the server, where the query is built.`,
	},
	{
		Slug: "task-2-3", Task: "Task 2.3", Title: "Try to Add a Second SQL Statement",
		Summary: "Try to run an UPDATE through the login form, and find out what stops you.",
		Route:   "/unsafe_home.php", OpenURL: "/index.html", OpenLabel: "Open SEED Lab login", NeedsVuln: true,
		Goal: `So far you only changed a <code>SELECT</code>. Try to change data from the login page by adding a second statement after a semicolon. <strong>This attack is supposed to fail</strong>; your job is to see why.`,
		Steps: []Step{
			{Text: `Start from the Task 2.1 username, which ends the first statement's string.`},
			{Text: `Add a semicolon and an <code>UPDATE</code> that changes Alice's salary.`},
			{Text: `Read the error, then check whether Alice's salary changed.`},
		},
		Hints: []template.HTML{
			`A semicolon separates two SQL statements. End your input with <code>#</code> so the leftover quote is ignored.`,
		},
		Solution: []Step{
			{Text: `Use this username with an empty password:`, Label: LabelUsername, Code: `Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #`},
			{Text: `Then check Alice in the SQL Console:`, Label: LabelConsole, Code: `SELECT Name, Salary FROM credential WHERE Name='Alice';`},
		},
		Checklist: []template.HTML{
			`You are not logged in, and the error mentions multi-statement SQL.`,
			`Alice's salary has not changed.`,
			`You can say what stops the attack: PHP's <code>mysqli::query()</code> sends one statement per call. Sapling copies that rule.`,
		},
		Vulnerable: &Snippet{File: "internal/vuln/auth.go", Code: `prepared, notes, err := db.PrepareVulnQuery(rawSQL)
if err != nil {
	trace.Blocked = true`},
		Secure:  secureLogin,
		Compare: `The one-statement rule is not a fix. It blocks this attack, but Task 2.1 still works because it needs only one statement. In the secure app the semicolon is just another character in a name.`,
	},
	{
		Slug: "task-3-1", Task: "Task 3.1", Title: "Raise Your Own Salary",
		Summary: "Use the profile form to change a field it was never meant to change.",
		Route:   "/unsafe_edit_backend.php", OpenURL: "/unsafe_edit_frontend.php", OpenLabel: "Open Edit Profile", NeedsVuln: true,
		Goal: `You are Alice. The profile form lets you change your nickname and contact details, but not your salary. Change your salary anyway.`,
		Steps: []Step{
			{Text: loginAlice},
			{Text: `Change your nickname normally and look at the <code>UPDATE</code> statement in the Inspector.`},
			{Text: `Type a nickname that adds a <code>Salary</code> assignment to that statement.`},
		},
		Hints: []template.HTML{
			`An <code>UPDATE</code> can set several columns, separated by commas.`,
			`The column is called <code>Salary</code>. Task 1 shows how to list all column names.`,
			`If you comment out the rest of the statement, you also remove its <code>WHERE</code>. Without one, <em>every</em> employee is changed.`,
		},
		Solution: []Step{
			{Text: saveNick, Label: LabelNickName, Code: `AliceNew', Salary=100000 WHERE Name='Alice' #`},
		},
		Checklist: []template.HTML{
			`Alice's dashboard shows a salary of <code>$100000</code>.`,
			`Nobody else's salary changed. Log in as Admin with Task 2.1 to check.`,
		},
		Vulnerable: vulnUpdate, Secure: secureUpdate,
		Compare: `In the secure app the list of columns is fixed before your input arrives. The same text is simply saved as a strange nickname, and the salary stays the same.`,
	},
	{
		Slug: "task-3-2", Task: "Task 3.2", Title: "Change Your Boss's Salary",
		Summary: "Edit another employee's record while logged in as Alice.",
		Route:   "/unsafe_edit_backend.php", OpenURL: "/unsafe_edit_frontend.php", OpenLabel: "Open Edit Profile", NeedsVuln: true,
		Goal: `Boby is your boss. Still logged in as Alice, set Boby's salary to 1.`,
		Steps: []Step{
			{Text: loginAlice},
			{Text: `Look at the end of the <code>UPDATE</code> statement: what decides whose record is changed?`},
			{Text: `Type a nickname that picks Boby's record instead of yours.`},
		},
		Hints: []template.HTML{
			`Your Task 3.1 input already has its own <code>WHERE</code> clause.`,
		},
		Solution: []Step{
			{Text: saveNick, Label: LabelNickName, Code: `BobyPoor', Salary=1 WHERE Name='Boby' #`},
		},
		Checklist: []template.HTML{
			`Boby's salary is <code>$1</code>. Log in as Admin with Task 2.1, or as Boby with <code>seedboby</code>, to check.`,
			`Alice's own salary did not change.`,
		},
		Vulnerable: vulnUpdate, Secure: secureUpdate,
		Compare: `Both apps add the ID of the logged-in user. In the vulnerable app your input comments that part out. In the secure app nothing you type can change the <code>WHERE ID = ?</code> clause.`,
	},
	{
		Slug: "task-3-3", Task: "Task 3.3", Title: "Take Over Boby's Account",
		Summary: "Replace Boby's password with one you know, then log in as Boby.",
		Route:   "/unsafe_edit_backend.php", OpenURL: "/unsafe_edit_frontend.php", OpenLabel: "Open Edit Profile", NeedsVuln: true,
		Goal: `Logged in as Alice, set Boby's password to something you choose. Then log in as Boby.`,
		Steps: []Step{
			{Text: loginAlice},
			{Text: `Type a nickname that changes Boby's <code>Password</code> column.`},
			{Text: `Log out, then log in as Boby with the new password.`},
		},
		Hints: []template.HTML{
			`The database stores the SHA-1 hash of a password, not the password. Storing plain text would lock Boby out.`,
			`MySQL can compute the hash for you with <code>SHA1('...')</code>.`,
		},
		Solution: []Step{
			{Text: saveNick, Label: LabelNickName, Code: `Hacked', Password=SHA1('newboby123') WHERE Name='Boby' #`},
			{Text: `Or use a hash you computed yourself:`, Label: LabelNickName, Code: `Hacked', Password='` + db.SHA1Hex("newboby123") + `' WHERE Name='Boby' #`},
			{Text: `Log out and sign in with this username:`, Label: LabelUsername, Code: `Boby`},
			{Text: `And this password:`, Label: LabelPassword, Code: `newboby123`},
		},
		Checklist: []template.HTML{
			`You can log in as <code>Boby</code> with your new password.`,
			`Boby's old password, <code>seedboby</code>, no longer works.`,
		},
		Vulnerable: vulnUpdate,
		Secure: &Snippet{File: "internal/secure/profile.go", Code: "const updateQuery = `UPDATE credential SET PasswordBcrypt = ? WHERE ID = ?`" + `
if err := bcrypt.CompareHashAndPassword([]byte(existingHash), []byte(currentPassword)); err != nil {
newHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
res, err := conn.ExecContext(ctx, updateQuery, string(newHash), sessionUserID)`},
		Compare: `The secure app changes passwords in a separate step that asks for the current password and only touches the logged-in user. It also stores bcrypt hashes, which are salted and much slower to guess than SHA-1.`,
	},
	{
		Slug: "task-4", Task: "Task 4", Title: "Fix the Query with a Prepared Statement",
		Summary: "Repair the vulnerable login query and test it against real attacks.",
		Route:   "/exercises/prepared-statement", OpenURL: "/exercises/prepared-statement", OpenLabel: "Open the Task 4 checker", NeedsVuln: true,
		Goal: `Switch sides. Rewrite the login query so that normal logins still work and every attack from Task 2 fails.`,
		Steps: []Step{
			{Text: `Open the checker and choose <strong>Check My Fix</strong> without changing anything, to see which attacks get through.`},
			{Text: `Replace each value in the query with a <code>?</code>, and choose what each <code>?</code> stands for.`},
			{Text: `Check again until every line passes.`},
		},
		Hints: []template.HTML{
			`The checker page has hints of its own. It uses a temporary copy of the database, so you cannot break anything.`,
		},
		Checklist: []template.HTML{
			`All 8 checks pass.`,
			`You can explain why <code>Admin'#</code> no longer works: the database already knows the shape of the query before it sees the value.`,
		},
	},
	{
		Slug: "query-logic-guide", Task: "Extra", Title: "See How Input Becomes SQL",
		Summary: "Compare the same input in a pasted-together query and a prepared one.",
		Route:   "/exercises/query-logic", OpenURL: "/exercises/query-logic", OpenLabel: "Open Query Lab",
		Goal: `Watch exactly where your input ends up in the SQL. Nothing is executed here, so try anything.`,
		Steps: []Step{
			{Text: `Open the Query Lab and choose <strong>Normal Login</strong>. Your input is highlighted inside the query.`},
			{Text: `Choose <strong>Task 2.1: Admin'#</strong> and see which part of the query is now a comment.`},
			{Text: `Pick a Task 3 example and find the <code>WHERE</code> clause that really applies.`},
			{Text: `Try your own input.`},
		},
		Checklist: []template.HTML{
			`You can point to the character that lets the input out of its quotes.`,
			`You can say why the prepared query looks the same whatever you type.`,
		},
	},
}
