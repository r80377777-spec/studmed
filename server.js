const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");

const app = express();
app.use(express.json());
app.use(express.static("public"));
app.use(session({
  secret: process.env.SESSION_SECRET || "change-this-before-deploying",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7*24*60*60*1000 }
}));

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false });

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'student',
      approved BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMP DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS tests (
      id SERIAL PRIMARY KEY, course INTEGER NOT NULL, subject TEXT NOT NULL,
      question TEXT NOT NULL, options JSONB NOT NULL, correct_index INTEGER NOT NULL,
      explanation TEXT DEFAULT '', created_at TIMESTAMP DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS attempts (
      id SERIAL PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      test_id INTEGER REFERENCES tests(id) ON DELETE CASCADE,
      selected_index INTEGER NOT NULL, is_correct BOOLEAN NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);
  if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    await pool.query(
      `INSERT INTO users(username,password_hash,role,approved) VALUES($1,$2,'admin',TRUE)
       ON CONFLICT(username) DO NOTHING`, [process.env.ADMIN_USERNAME, hash]
    );
  }
}
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const auth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:"Войдите в аккаунт"});
const admin = (req,res,next) => req.session.user?.role === "admin" ? next() : res.status(403).json({error:"Нет доступа"});

app.post("/api/register", asyncRoute(async(req,res)=>{
  const {username,password}=req.body;
  if(!/^[a-zA-Z0-9_]{3,24}$/.test(username||"") || typeof password!=="string" || password.length<8)
    return res.status(400).json({error:"Логин: 3–24 символа (латиница, цифры, _); пароль: минимум 8 символов"});
  const hash=await bcrypt.hash(password,12);
  try {
    await pool.query("INSERT INTO users(username,password_hash) VALUES($1,$2)",[username,hash]);
    res.json({message:"Заявка отправлена. Дождитесь одобрения администратора."});
  } catch(e) { if(e.code==="23505") return res.status(409).json({error:"Такой логин уже занят"}); throw e; }
}));
app.post("/api/login", asyncRoute(async(req,res)=>{
  const {username,password}=req.body;
  const q=await pool.query("SELECT id,username,password_hash,role,approved FROM users WHERE username=$1",[username]);
  const u=q.rows[0];
  if(!u || !(await bcrypt.compare(password||"",u.password_hash))) return res.status(401).json({error:"Неверный логин или пароль"});
  if(!u.approved) return res.status(403).json({error:"Заявка ещё не одобрена администратором"});
  req.session.user={id:u.id,username:u.username,role:u.role};
  res.json({user:req.session.user});
}));
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({message:"Вы вышли"})));
app.get("/api/me",(req,res)=>res.json({user:req.session.user||null}));
app.get("/api/pending",auth,admin,asyncRoute(async(req,res)=>{
  const q=await pool.query("SELECT id,username,created_at FROM users WHERE approved=FALSE ORDER BY created_at");
  res.json(q.rows);
}));
app.post("/api/approve/:id",auth,admin,asyncRoute(async(req,res)=>{
  await pool.query("UPDATE users SET approved=TRUE WHERE id=$1 AND role='student'",[req.params.id]); res.json({message:"Доступ открыт"});
}));
app.delete("/api/users/:id",auth,admin,asyncRoute(async(req,res)=>{
  await pool.query("DELETE FROM users WHERE id=$1 AND role='student'",[req.params.id]); res.json({message:"Заявка удалена"});
}));
app.get("/api/tests",auth,asyncRoute(async(req,res)=>{
  const q=await pool.query("SELECT id,course,subject,question,options,explanation FROM tests ORDER BY course,subject,id");
  res.json(q.rows);
}));
app.post("/api/tests",auth,admin,asyncRoute(async(req,res)=>{
  const {course,subject,question,options,correct_index,explanation=""}=req.body;
  if(!Number.isInteger(+course)||+course<1||+course>6||!subject?.trim()||!question?.trim()||
     !Array.isArray(options)||options.length!==4||options.some(x=>!String(x).trim())||
     !Number.isInteger(+correct_index)||+correct_index<0||+correct_index>3)
    return res.status(400).json({error:"Проверьте курс, предмет, вопрос и четыре варианта ответа"});
  const q=await pool.query(
    "INSERT INTO tests(course,subject,question,options,correct_index,explanation) VALUES($1,$2,$3,$4,$5,$6) RETURNING id",
    [+course,subject.trim(),question.trim(),JSON.stringify(options),+correct_index,explanation]
  );
  res.json({id:q.rows[0].id,message:"Тест добавлен"});
}));
app.put("/api/tests/:id",auth,admin,asyncRoute(async(req,res)=>{
  const {course,subject,question,options,correct_index,explanation=""}=req.body;
  if(!Array.isArray(options)||options.length!==4||+correct_index<0||+correct_index>3) return res.status(400).json({error:"Нужны четыре варианта и один правильный ответ"});
  await pool.query("UPDATE tests SET course=$1,subject=$2,question=$3,options=$4,correct_index=$5,explanation=$6 WHERE id=$7",
    [+course,subject,question,JSON.stringify(options),+correct_index,explanation,req.params.id]);
  res.json({message:"Тест изменён"});
}));
app.delete("/api/tests/:id",auth,admin,asyncRoute(async(req,res)=>{
  await pool.query("DELETE FROM tests WHERE id=$1",[req.params.id]); res.json({message:"Тест удалён"});
}));
app.post("/api/answer",auth,asyncRoute(async(req,res)=>{
  const {test_id,selected_index}=req.body;
  const q=await pool.query("SELECT correct_index,explanation FROM tests WHERE id=$1",[test_id]);
  if(!q.rows[0]) return res.status(404).json({error:"Вопрос не найден"});
  const correct=Number(selected_index)===q.rows[0].correct_index;
  await pool.query("INSERT INTO attempts(user_id,test_id,selected_index,is_correct) VALUES($1,$2,$3,$4)",
    [req.session.user.id,test_id,selected_index,correct]);
  res.json({correct,correct_index:q.rows[0].correct_index,explanation:q.rows[0].explanation});
}));
app.get("/api/results",auth,asyncRoute(async(req,res)=>{
  const q=await pool.query("SELECT COUNT(*)::int AS total, COUNT(*) FILTER(WHERE is_correct)::int AS correct FROM attempts WHERE user_id=$1",[req.session.user.id]);
  res.json(q.rows[0]);
}));
app.use((err,req,res,next)=>{ console.error(err); res.status(500).json({error:"Ошибка сервера. Попробуйте позже."}); });
const port=process.env.PORT||3000;
init().then(()=>app.listen(port,()=>console.log("STUDMED running on "+port))).catch(e=>{console.error(e);process.exit(1)});
