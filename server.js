const express=require('express');
const session=require('express-session');
const PgSession=require('connect-pg-simple')(session);
const {Pool}=require('pg');
const bcrypt=require('bcryptjs');
const path=require('path');
const fs=require('fs');
const {AsyncLocalStorage}=require('async_hooks');
const crypto=require('crypto');
const {rateLimit}=require('express-rate-limit');
const als=new AsyncLocalStorage();
const app=express();
app.set('trust proxy',1);
const registrationLimiter=rateLimit({windowMs:60*60*1000,limit:5,standardHeaders:'draft-7',legacyHeaders:false,message:{error:'Too many registration attempts. Try again later.'}});
const loginLimiter=rateLimit({windowMs:15*60*1000,limit:12,standardHeaders:'draft-7',legacyHeaders:false,message:{error:'Too many login attempts. Try again later.'}});
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL?{rejectUnauthorized:false}:false});
// Tenant context is applied transaction-locally to every request query. Preserve pg callback APIs for the session store.
const rawPoolQuery=pool.query.bind(pool), rawConnect=pool.connect.bind(pool);
pool.query=function(...input){const args=input.slice(),callback=typeof args[args.length-1]==='function'?args.pop():null,ctx=als.getStore();const run=async()=>{if(!ctx?.tenantId)return rawPoolQuery(...args);const c=await rawConnect();try{await c.query('BEGIN');await c.query("SELECT set_config('app.tenant_id',$1,true)",[String(ctx.tenantId)]);const out=await c.query(...args);await c.query('COMMIT');return out;}catch(e){try{await c.query('ROLLBACK')}catch{}throw e;}finally{c.release()}};const promise=run();if(callback){promise.then(r=>callback(null,r),e=>callback(e));return;}return promise;};
function tenantClient(client,ctx){if(!ctx?.tenantId)return client;const raw=client.query.bind(client);client.query=function(...input){const args=input.slice(),callback=typeof args[args.length-1]==='function'?args.pop():null;const run=async()=>{const sql=typeof args[0]==='string'?args[0]:args[0]?.text;const result=await raw(...args);if(/^\s*BEGIN\b/i.test(sql||''))await raw("SELECT set_config('app.tenant_id',$1,true)",[String(ctx.tenantId)]);return result;};const promise=run();if(callback){promise.then(r=>callback(null,r),e=>callback(e));return;}return promise;};return client;}
pool.connect=function(...input){const args=input.slice(),callback=typeof args[args.length-1]==='function'?args.pop():null,ctx=als.getStore();const promise=rawConnect().then(c=>tenantClient(c,ctx));if(callback){promise.then(c=>callback(null,c,c.release.bind(c)),e=>callback(e));return;}return promise;};

app.use(express.json());
app.use(express.urlencoded({extended:true}));
app.use(session({store:process.env.DATABASE_URL?new PgSession({pool,createTableIfMissing:true}):undefined,secret:process.env.SESSION_SECRET||'change-this-secret',resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:'lax',secure:process.env.NODE_ENV==='production',maxAge:12*60*60*1000}}));
app.use((req,res,next)=>{const tid=req.session?.user?.tenant_id;if(tid)als.run({tenantId:tid},next);else next()});
app.use((req,res,next)=>{if(req.path.startsWith('/api/')&&req.session?.user&&req.session.user.subscription_expires_at&&new Date(req.session.user.subscription_expires_at)<new Date()&&!['/api/me','/api/logout','/api/subscription'].includes(req.path))return res.status(402).json({error:'Subscription expired. Contact the provider to renew.'});next()});
const roles=['admin','manager','cashier','storekeeper','waiter'];
const asyncRoute=fn=>(req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);
async function init(){
 await pool.query(`
 CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL,full_name TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'cashier',active BOOLEAN DEFAULT TRUE,created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS products(id SERIAL PRIMARY KEY,name TEXT NOT NULL,category TEXT DEFAULT 'Drinks',sku TEXT UNIQUE,unit TEXT DEFAULT 'bottle',cost NUMERIC(12,2) DEFAULT 0,price NUMERIC(12,2) NOT NULL,stock NUMERIC(12,2) DEFAULT 0,min_stock NUMERIC(12,2) DEFAULT 5,active BOOLEAN DEFAULT TRUE,created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS sales(id SERIAL PRIMARY KEY,receipt_no TEXT UNIQUE NOT NULL,subtotal NUMERIC(12,2) NOT NULL,total NUMERIC(12,2) NOT NULL,payment_method TEXT NOT NULL,amount_paid NUMERIC(12,2) NOT NULL,served_by INTEGER REFERENCES users(id),created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS sale_items(id SERIAL PRIMARY KEY,sale_id INTEGER REFERENCES sales(id) ON DELETE CASCADE,product_id INTEGER REFERENCES products(id),product_name TEXT NOT NULL,qty NUMERIC(12,2) NOT NULL,unit_price NUMERIC(12,2) NOT NULL,line_total NUMERIC(12,2) NOT NULL);
 CREATE TABLE IF NOT EXISTS stock_movements(id SERIAL PRIMARY KEY,product_id INTEGER REFERENCES products(id),movement_type TEXT NOT NULL,quantity NUMERIC(12,2) NOT NULL,note TEXT,created_by INTEGER REFERENCES users(id),created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS expenses(id SERIAL PRIMARY KEY,description TEXT NOT NULL,category TEXT DEFAULT 'General',amount NUMERIC(12,2) NOT NULL,payment_method TEXT DEFAULT 'Cash',recorded_by INTEGER REFERENCES users(id),created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS employees(id SERIAL PRIMARY KEY,full_name TEXT NOT NULL,phone TEXT,job_title TEXT,salary NUMERIC(12,2) DEFAULT 0,active BOOLEAN DEFAULT TRUE,created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS audit_logs(id SERIAL PRIMARY KEY,user_id INTEGER REFERENCES users(id),action TEXT NOT NULL,details TEXT,created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS suppliers(id SERIAL PRIMARY KEY,name TEXT NOT NULL,phone TEXT,email TEXT,address TEXT,created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS purchases(id SERIAL PRIMARY KEY,supplier_id INTEGER REFERENCES suppliers(id),invoice_no TEXT, total NUMERIC(12,2) NOT NULL,payment_method TEXT DEFAULT 'Cash',notes TEXT,received_by INTEGER REFERENCES users(id),created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS purchase_items(id SERIAL PRIMARY KEY,purchase_id INTEGER REFERENCES purchases(id) ON DELETE CASCADE,product_id INTEGER REFERENCES products(id),product_name TEXT NOT NULL,qty NUMERIC(12,2) NOT NULL,cost NUMERIC(12,2) NOT NULL,line_total NUMERIC(12,2) NOT NULL);
 CREATE TABLE IF NOT EXISTS shifts(id SERIAL PRIMARY KEY,user_id INTEGER REFERENCES users(id),opening_cash NUMERIC(12,2) DEFAULT 0,closing_cash NUMERIC(12,2),expected_cash NUMERIC(12,2),status TEXT DEFAULT 'open',opened_at TIMESTAMPTZ DEFAULT NOW(),closed_at TIMESTAMPTZ);
 CREATE TABLE IF NOT EXISTS attendance(id SERIAL PRIMARY KEY,employee_id INTEGER REFERENCES employees(id),work_date DATE NOT NULL DEFAULT CURRENT_DATE,status TEXT NOT NULL DEFAULT 'Present',notes TEXT,recorded_by INTEGER REFERENCES users(id),UNIQUE(employee_id,work_date));
 CREATE TABLE IF NOT EXISTS payroll(id SERIAL PRIMARY KEY,employee_id INTEGER REFERENCES employees(id),period TEXT NOT NULL,basic_pay NUMERIC(12,2) NOT NULL,allowances NUMERIC(12,2) DEFAULT 0,deductions NUMERIC(12,2) DEFAULT 0,net_pay NUMERIC(12,2) NOT NULL,status TEXT DEFAULT 'Pending',paid_by INTEGER REFERENCES users(id),paid_at TIMESTAMPTZ,created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS business_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS tenants(id SERIAL PRIMARY KEY,bar_name TEXT NOT NULL,slug TEXT UNIQUE NOT NULL,owner_name TEXT NOT NULL,owner_email TEXT NOT NULL,owner_phone TEXT NOT NULL,owner_password TEXT NOT NULL,owner_username TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',plan TEXT,subscription_expires_at TIMESTAMPTZ,approved_at TIMESTAMPTZ,created_at TIMESTAMPTZ DEFAULT NOW(),telegram_chat_id TEXT,telegram_link_token TEXT,last_reminder_for DATE);
 CREATE TABLE IF NOT EXISTS subscription_events(id SERIAL PRIMARY KEY,tenant_id INTEGER REFERENCES tenants(id),action TEXT NOT NULL,plan TEXT,amount NUMERIC(12,2),period_start TIMESTAMPTZ,period_end TIMESTAMPTZ,notes TEXT,created_at TIMESTAMPTZ DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS platform_admins(id SERIAL PRIMARY KEY,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW());
 `);
 // Upgrade existing business tables to tenant-scoped rows. Existing data belongs to the legacy workspace.
 await pool.query("INSERT INTO tenants(id,bar_name,slug,owner_name,owner_email,owner_phone,owner_password,owner_username,status,plan,subscription_expires_at,approved_at) VALUES(1,'My Bar','my-bar','System Owner','owner@example.invalid','', '', 'admin','active','yearly',NOW()+INTERVAL '100 years',NOW()) ON CONFLICT(id) DO NOTHING");
 await pool.query("SELECT setval(pg_get_serial_sequence('tenants','id'),GREATEST((SELECT COALESCE(MAX(id),1) FROM tenants),1))");
 const tenantTables=['users','products','sales','sale_items','stock_movements','expenses','employees','audit_logs','suppliers','purchases','purchase_items','shifts','attendance','payroll','business_settings'];
 for(const t of tenantTables){await pool.query(`ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS tenant_id INTEGER`);await pool.query(`UPDATE ${t} SET tenant_id=1 WHERE tenant_id IS NULL`);await pool.query(`ALTER TABLE ${t} ALTER COLUMN tenant_id SET DEFAULT NULLIF(current_setting('app.tenant_id',true),'')::integer`);await pool.query(`ALTER TABLE ${t} ALTER COLUMN tenant_id SET NOT NULL`);await pool.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);await pool.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);await pool.query(`DROP POLICY IF EXISTS tenant_isolation ON ${t}`);await pool.query(`CREATE POLICY tenant_isolation ON ${t} USING (tenant_id=NULLIF(current_setting('app.tenant_id',true),'')::integer) WITH CHECK (tenant_id=NULLIF(current_setting('app.tenant_id',true),'')::integer)`);}
 // Per-bar keys and usernames; remove old global uniqueness where it blocks separate tenants.
 await pool.query("ALTER TABLE tenants ADD COLUMN IF NOT EXISTS last_reminder_for DATE");
 await pool.query("ALTER TABLE business_settings DROP CONSTRAINT IF EXISTS business_settings_pkey");
 await pool.query("ALTER TABLE business_settings DROP CONSTRAINT IF EXISTS business_settings_tenant_key");
 await pool.query("ALTER TABLE business_settings ADD CONSTRAINT business_settings_tenant_key PRIMARY KEY(tenant_id,key)");
 await pool.query("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_username_key");
 await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS users_tenant_username_uq ON users(tenant_id,username)");
 await pool.query("ALTER TABLE products DROP CONSTRAINT IF EXISTS products_sku_key");
 await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS products_tenant_sku_uq ON products(tenant_id,sku) WHERE sku IS NOT NULL");
 await als.run({tenantId:1},async()=>{const n=await pool.query('SELECT id FROM users WHERE username=$1',['admin']);if(!n.rowCount){const hash=await bcrypt.hash(process.env.ADMIN_PASSWORD||'ChangeMe123!',10);await pool.query('INSERT INTO users(username,password,full_name,role) VALUES($1,$2,$3,$4)',[process.env.ADMIN_USERNAME||'admin',hash,'System Administrator','admin']);}});
}
function auth(req,res,next){if(!req.session.user)return res.status(401).json({error:'Please log in'});next();}
function allow(...allowed){return (req,res,next)=>{if(!req.session.user)return res.status(401).json({error:'Please log in'});if(!allowed.includes(req.session.user.role))return res.status(403).json({error:'Permission denied'});next();};}
async function log(req,action,details=''){await pool.query('INSERT INTO audit_logs(user_id,action,details) VALUES($1,$2,$3)',[req.session.user?.id,action,details]);}
app.post('/api/login',loginLimiter,asyncRoute(async(req,res)=>{const {username,password}=req.body;const slug=String(req.body.tenant_slug||'my-bar').toLowerCase();const t=await pool.query("SELECT id,bar_name,slug,status,subscription_expires_at FROM tenants WHERE slug=$1",[slug]);if(!t.rowCount||t.rows[0].status!=='active')return res.status(403).json({error:'This bar account is not active. Contact the system provider.'});const tenant=t.rows[0];return als.run({tenantId:tenant.id},async()=>{const q=await pool.query('SELECT * FROM users WHERE username=$1 AND active=true',[username]);if(!q.rowCount||!await bcrypt.compare(password,q.rows[0].password))return res.status(401).json({error:'Invalid username or password'});if(tenant.subscription_expires_at && new Date(tenant.subscription_expires_at)<new Date())return res.status(402).json({error:'Subscription expired. Renew to continue.'});const u=q.rows[0];req.session.user={id:u.id,tenant_id:tenant.id,tenant_slug:tenant.slug,tenant_name:tenant.bar_name,username:u.username,name:u.full_name,role:u.role,subscription_expires_at:tenant.subscription_expires_at};res.json({user:req.session.user});});}));
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/me',(req,res)=>res.json({user:req.session.user||null}));
app.get('/api/tenant-info',asyncRoute(async(req,res)=>{const slug=String(req.query.slug||'').toLowerCase();const q=await pool.query('SELECT bar_name,slug,status,subscription_expires_at FROM tenants WHERE slug=$1',[slug]);if(!q.rowCount)return res.status(404).json({error:'Bar link not found'});res.json(q.rows[0])}));
app.get('/api/dashboard',auth,asyncRoute(async(req,res)=>{const [today,month,stock,top,expense]=await Promise.all([
 pool.query("SELECT COALESCE(SUM(total),0) total,COUNT(*) orders FROM sales WHERE created_at::date=CURRENT_DATE"),
 pool.query("SELECT COALESCE(SUM(total),0) total,COUNT(*) orders FROM sales WHERE date_trunc('month',created_at)=date_trunc('month',CURRENT_DATE)"),
 pool.query("SELECT COUNT(*) total,COUNT(*) FILTER(WHERE stock<=min_stock) low FROM products WHERE active=true"),
 pool.query("SELECT product_name,SUM(qty) qty,SUM(line_total) revenue FROM sale_items GROUP BY product_name ORDER BY qty DESC LIMIT 5"),
 pool.query("SELECT COALESCE(SUM(amount),0) total FROM expenses WHERE created_at::date=CURRENT_DATE")
]);res.json({today:today.rows[0],month:month.rows[0],stock:stock.rows[0],top:top.rows,expenses:expense.rows[0]});}));
app.get('/api/products',auth,asyncRoute(async(req,res)=>{const q=await pool.query('SELECT * FROM products WHERE active=true ORDER BY name');res.json(q.rows);}));
app.post('/api/products',allow('admin','manager','storekeeper'),asyncRoute(async(req,res)=>{const {name,category,sku,unit,cost,price,stock,min_stock}=req.body;if(!name||Number(price)<0)return res.status(400).json({error:'Product name and valid price required'});const q=await pool.query('INSERT INTO products(name,category,sku,unit,cost,price,stock,min_stock) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *',[name,category||'Drinks',sku||null,unit||'bottle',Number(cost)||0,Number(price),Number(stock)||0,Number(min_stock)||5]);await log(req,'PRODUCT_CREATED',name);res.json(q.rows[0]);}));
app.put('/api/products/:id',allow('admin','manager','storekeeper'),asyncRoute(async(req,res)=>{const {name,category,sku,unit,cost,price,min_stock}=req.body;const q=await pool.query('UPDATE products SET name=$1,category=$2,sku=$3,unit=$4,cost=$5,price=$6,min_stock=$7 WHERE id=$8 RETURNING *',[name,category,sku||null,unit,cost,price,min_stock,req.params.id]);if(!q.rowCount)return res.status(404).json({error:'Product not found'});await log(req,'PRODUCT_UPDATED',name);res.json(q.rows[0]);}));
app.post('/api/stock',allow('admin','manager','storekeeper'),asyncRoute(async(req,res)=>{const {product_id,quantity,movement_type,note}=req.body;const qty=Number(quantity);if(!qty||qty<=0||!['in','out','adjustment'].includes(movement_type))return res.status(400).json({error:'Invalid stock movement'});const client=await pool.connect();try{await client.query('BEGIN');const p=await client.query('SELECT * FROM products WHERE id=$1 FOR UPDATE',[product_id]);if(!p.rowCount)throw Error('Product not found');const delta=movement_type==='in'?qty:movement_type==='out'?-qty:qty-Number(p.rows[0].stock);const next=Number(p.rows[0].stock)+delta;if(next<0)throw Error('Insufficient stock');await client.query('UPDATE products SET stock=$1 WHERE id=$2',[next,product_id]);await client.query('INSERT INTO stock_movements(product_id,movement_type,quantity,note,created_by) VALUES($1,$2,$3,$4,$5)',[product_id,movement_type,qty,note||'',req.session.user.id]);await client.query('COMMIT');await log(req,'STOCK_'+movement_type,p.rows[0].name+' '+qty);res.json({ok:true,stock:next});}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}}));
app.post('/api/sales',allow('admin','manager','cashier','waiter'),asyncRoute(async(req,res)=>{const {items,payment_method,amount_paid}=req.body;if(!Array.isArray(items)||!items.length)return res.status(400).json({error:'Cart is empty'});if(!['Cash','M-Pesa','Card','Other'].includes(payment_method))return res.status(400).json({error:'Invalid payment method'});const client=await pool.connect();try{await client.query('BEGIN');let subtotal=0,lines=[];for(const item of items){const qty=Number(item.qty);if(!qty||qty<=0)throw Error('Invalid quantity');const p=await client.query('SELECT * FROM products WHERE id=$1 AND active=true FOR UPDATE',[item.product_id]);if(!p.rowCount)throw Error('Product not found');if(Number(p.rows[0].stock)<qty)throw Error('Insufficient stock for '+p.rows[0].name);const line=Number(p.rows[0].price)*qty;subtotal+=line;lines.push({p:p.rows[0],qty,line});}
 const paid=Number(amount_paid);if(!Number.isFinite(paid)||paid<subtotal)throw Error('Amount paid is less than total');const receipt=(req.session.user.tenant_slug||'BAR').toUpperCase().slice(0,12)+'-'+Date.now();const sale=await client.query('INSERT INTO sales(receipt_no,subtotal,total,payment_method,amount_paid,served_by) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',[receipt,subtotal,subtotal,payment_method,paid,req.session.user.id]);for(const l of lines){await client.query('INSERT INTO sale_items(sale_id,product_id,product_name,qty,unit_price,line_total) VALUES($1,$2,$3,$4,$5,$6)',[sale.rows[0].id,l.p.id,l.p.name,l.qty,l.p.price,l.line]);await client.query('UPDATE products SET stock=stock-$1 WHERE id=$2',[l.qty,l.p.id]);await client.query('INSERT INTO stock_movements(product_id,movement_type,quantity,note,created_by) VALUES($1,$2,$3,$4,$5)',[l.p.id,'out',l.qty,'Sale '+receipt,req.session.user.id]);}await client.query('COMMIT');await log(req,'SALE_COMPLETED',receipt+' KES '+subtotal);res.json({sale:sale.rows[0],items:lines.map(l=>({name:l.p.name,qty:l.qty,price:l.p.price,total:l.line})) ,change:paid-subtotal});}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}}));
app.get('/api/sales',auth,asyncRoute(async(req,res)=>{const q=await pool.query('SELECT s.*,u.full_name cashier FROM sales s LEFT JOIN users u ON u.id=s.served_by ORDER BY s.created_at DESC LIMIT 300');res.json(q.rows);}));
app.get('/api/expenses',auth,asyncRoute(async(req,res)=>{const q=await pool.query('SELECT e.*,u.full_name recorded_by_name FROM expenses e LEFT JOIN users u ON u.id=e.recorded_by ORDER BY e.created_at DESC LIMIT 300');res.json(q.rows);}));
app.post('/api/expenses',allow('admin','manager'),asyncRoute(async(req,res)=>{const {description,category,amount,payment_method}=req.body;if(!description||Number(amount)<=0)return res.status(400).json({error:'Description and valid amount required'});const q=await pool.query('INSERT INTO expenses(description,category,amount,payment_method,recorded_by) VALUES($1,$2,$3,$4,$5) RETURNING *',[description,category||'General',amount,payment_method||'Cash',req.session.user.id]);await log(req,'EXPENSE_RECORDED',description+' KES '+amount);res.json(q.rows[0]);}));
app.get('/api/employees',allow('admin','manager'),asyncRoute(async(req,res)=>{const q=await pool.query('SELECT * FROM employees ORDER BY full_name');res.json(q.rows);}));
app.post('/api/employees',allow('admin','manager'),asyncRoute(async(req,res)=>{const {full_name,phone,job_title,salary}=req.body;if(!full_name)return res.status(400).json({error:'Employee name required'});const q=await pool.query('INSERT INTO employees(full_name,phone,job_title,salary) VALUES($1,$2,$3,$4) RETURNING *',[full_name,phone||'',job_title||'',Number(salary)||0]);await log(req,'EMPLOYEE_CREATED',full_name);res.json(q.rows[0]);}));
app.get('/api/reports/daily',allow('admin','manager'),asyncRoute(async(req,res)=>{const q=await pool.query("SELECT created_at::date day,COUNT(*) orders,SUM(total) sales,SUM(total)-COALESCE((SELECT SUM(amount) FROM expenses e WHERE e.created_at::date=s.created_at::date),0) net_after_expenses FROM sales s GROUP BY created_at::date ORDER BY day DESC LIMIT 31");res.json(q.rows);}));
app.get('/api/audit',allow('admin'),asyncRoute(async(req,res)=>{const q=await pool.query('SELECT a.*,u.username FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC LIMIT 300');res.json(q.rows);}));
app.post('/api/users',allow('admin'),asyncRoute(async(req,res)=>{const {username,password,full_name,role}=req.body;if(!username||!password||!full_name||!roles.includes(role))return res.status(400).json({error:'Complete valid user details required'});const hash=await bcrypt.hash(password,10);const q=await pool.query('INSERT INTO users(username,password,full_name,role) VALUES($1,$2,$3,$4) RETURNING id,username,full_name,role',[username,hash,full_name,role]);await log(req,'USER_CREATED',username+' '+role);res.json(q.rows[0]);}));

app.get('/api/suppliers',allow('admin','manager','storekeeper'),asyncRoute(async(req,res)=>{res.json((await pool.query('SELECT * FROM suppliers ORDER BY name')).rows)}));
app.post('/api/suppliers',allow('admin','manager','storekeeper'),asyncRoute(async(req,res)=>{const {name,phone,email,address}=req.body;if(!name)return res.status(400).json({error:'Supplier name required'});const q=await pool.query('INSERT INTO suppliers(name,phone,email,address) VALUES($1,$2,$3,$4) RETURNING *',[name,phone||'',email||'',address||'']);await log(req,'SUPPLIER_CREATED',name);res.json(q.rows[0])}));
app.post('/api/purchases',allow('admin','manager','storekeeper'),asyncRoute(async(req,res)=>{const {supplier_id,invoice_no,payment_method,notes,items}=req.body;if(!Array.isArray(items)||!items.length)return res.status(400).json({error:'Add at least one purchase item'});const client=await pool.connect();try{await client.query('BEGIN');let total=0,lines=[];for(const i of items){const qty=Number(i.qty),cost=Number(i.cost);if(qty<=0||cost<0)throw Error('Invalid purchase quantity or cost');const p=await client.query('SELECT * FROM products WHERE id=$1 FOR UPDATE',[i.product_id]);if(!p.rowCount)throw Error('Product not found');lines.push({p:p.rows[0],qty,cost,line:qty*cost});total+=qty*cost;}const pur=await client.query('INSERT INTO purchases(supplier_id,invoice_no,total,payment_method,notes,received_by) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',[supplier_id||null,invoice_no||'',total,payment_method||'Cash',notes||'',req.session.user.id]);for(const l of lines){await client.query('INSERT INTO purchase_items(purchase_id,product_id,product_name,qty,cost,line_total) VALUES($1,$2,$3,$4,$5,$6)',[pur.rows[0].id,l.p.id,l.p.name,l.qty,l.cost,l.line]);await client.query('UPDATE products SET stock=stock+$1,cost=$2 WHERE id=$3',[l.qty,l.cost,l.p.id]);await client.query('INSERT INTO stock_movements(product_id,movement_type,quantity,note,created_by) VALUES($1,$2,$3,$4,$5)',[l.p.id,'in',l.qty,'Purchase '+(invoice_no||pur.rows[0].id),req.session.user.id]);}await client.query('COMMIT');await log(req,'PURCHASE_RECEIVED','Purchase '+pur.rows[0].id+' KES '+total);res.json({purchase:pur.rows[0],total});}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}}));
app.get('/api/purchases',allow('admin','manager','storekeeper'),asyncRoute(async(req,res)=>{res.json((await pool.query('SELECT p.*,s.name supplier,u.full_name received_by_name FROM purchases p LEFT JOIN suppliers s ON s.id=p.supplier_id LEFT JOIN users u ON u.id=p.received_by ORDER BY p.created_at DESC LIMIT 300')).rows)}));
app.get('/api/attendance',allow('admin','manager'),asyncRoute(async(req,res)=>{res.json((await pool.query('SELECT a.*,e.full_name FROM attendance a JOIN employees e ON e.id=a.employee_id ORDER BY work_date DESC LIMIT 300')).rows)}));
app.post('/api/attendance',allow('admin','manager'),asyncRoute(async(req,res)=>{const {employee_id,work_date,status,notes}=req.body;if(!['Present','Absent','Late','Off'].includes(status))return res.status(400).json({error:'Invalid attendance status'});const q=await pool.query('INSERT INTO attendance(employee_id,work_date,status,notes,recorded_by) VALUES($1,$2,$3,$4,$5) ON CONFLICT(employee_id,work_date) DO UPDATE SET status=EXCLUDED.status,notes=EXCLUDED.notes RETURNING *',[employee_id,work_date||new Date().toISOString().slice(0,10),status,notes||'',req.session.user.id]);await log(req,'ATTENDANCE_RECORDED','Employee '+employee_id+' '+status);res.json(q.rows[0])}));
app.get('/api/payroll',allow('admin','manager'),asyncRoute(async(req,res)=>{res.json((await pool.query('SELECT p.*,e.full_name FROM payroll p JOIN employees e ON e.id=p.employee_id ORDER BY p.created_at DESC LIMIT 300')).rows)}));
app.post('/api/payroll',allow('admin','manager'),asyncRoute(async(req,res)=>{const {employee_id,period,basic_pay,allowances,deductions}=req.body;const b=Number(basic_pay),a=Number(allowances)||0,d=Number(deductions)||0;if(!employee_id||!period||b<0||d<0||b+a<d)return res.status(400).json({error:'Check payroll details'});const q=await pool.query('INSERT INTO payroll(employee_id,period,basic_pay,allowances,deductions,net_pay) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',[employee_id,period,b,a,d,b+a-d]);await log(req,'PAYROLL_CREATED','Employee '+employee_id+' '+period);res.json(q.rows[0])}));
app.post('/api/payroll/:id/pay',allow('admin','manager'),asyncRoute(async(req,res)=>{const q=await pool.query("UPDATE payroll SET status='Paid',paid_by=$1,paid_at=NOW() WHERE id=$2 AND status='Pending' RETURNING *",[req.session.user.id,req.params.id]);if(!q.rowCount)return res.status(400).json({error:'Payroll not found or already paid'});await log(req,'PAYROLL_PAID','Payroll '+req.params.id);res.json(q.rows[0])}));
app.get('/api/shift',auth,asyncRoute(async(req,res)=>{const q=await pool.query("SELECT * FROM shifts WHERE user_id=$1 AND status='open' ORDER BY opened_at DESC LIMIT 1",[req.session.user.id]);res.json(q.rows[0]||null)}));
app.post('/api/shift/open',auth,asyncRoute(async(req,res)=>{const exists=await pool.query("SELECT id FROM shifts WHERE user_id=$1 AND status='open'",[req.session.user.id]);if(exists.rowCount)return res.status(400).json({error:'You already have an open shift'});const q=await pool.query('INSERT INTO shifts(user_id,opening_cash) VALUES($1,$2) RETURNING *',[req.session.user.id,Math.max(0,Number(req.body.opening_cash)||0)]);await log(req,'SHIFT_OPENED','Shift '+q.rows[0].id);res.json(q.rows[0])}));
app.post('/api/shift/close',auth,asyncRoute(async(req,res)=>{const q=await pool.query("SELECT * FROM shifts WHERE user_id=$1 AND status='open' ORDER BY opened_at DESC LIMIT 1",[req.session.user.id]);if(!q.rowCount)return res.status(400).json({error:'No open shift'});const shift=q.rows[0];const sales=await pool.query("SELECT COALESCE(SUM(total),0) total FROM sales WHERE served_by=$1 AND payment_method='Cash' AND created_at >= $2",[req.session.user.id,shift.opened_at]);const exp=await pool.query("SELECT COALESCE(SUM(amount),0) total FROM expenses WHERE recorded_by=$1 AND payment_method='Cash' AND created_at >= $2",[req.session.user.id,shift.opened_at]);const expected=Number(shift.opening_cash)+Number(sales.rows[0].total)-Number(exp.rows[0].total);const actual=Number(req.body.closing_cash);if(!Number.isFinite(actual)||actual<0)return res.status(400).json({error:'Enter valid closing cash'});const u=await pool.query("UPDATE shifts SET closing_cash=$1,expected_cash=$2,status='closed',closed_at=NOW() WHERE id=$3 RETURNING *",[actual,expected,shift.id]);await log(req,'SHIFT_CLOSED','Shift '+shift.id+' variance '+(actual-expected));res.json(u.rows[0])}));
app.get('/api/settings',allow('admin','manager'),asyncRoute(async(req,res)=>{res.json(Object.fromEntries((await pool.query('SELECT key,value FROM business_settings')).rows.map(x=>[x.key,x.value])))}));
app.put('/api/settings',allow('admin'),asyncRoute(async(req,res)=>{const allowed=['business_phone','business_address','currency'];for(const k of allowed)if(req.body[k]!==undefined)await pool.query('INSERT INTO business_settings(key,value) VALUES($1,$2) ON CONFLICT(tenant_id,key) DO UPDATE SET value=EXCLUDED.value',[k,String(req.body[k])]);await log(req,'SETTINGS_UPDATED','Business settings');res.json({ok:true})}));
app.post('/api/change-password',auth,asyncRoute(async(req,res)=>{const {current_password,new_password}=req.body;if(!new_password||new_password.length<10)return res.status(400).json({error:'New password must be at least 10 characters'});const q=await pool.query('SELECT password FROM users WHERE id=$1',[req.session.user.id]);if(!await bcrypt.compare(current_password,q.rows[0].password))return res.status(400).json({error:'Current password is incorrect'});const hash=await bcrypt.hash(new_password,10);await pool.query('UPDATE users SET password=$1 WHERE id=$2',[hash,req.session.user.id]);await log(req,'PASSWORD_CHANGED','User changed password');res.json({ok:true})}));


// Public tenant registration; approval and subscription credit are controlled by the provider in Telegram.
app.post('/api/register',registrationLimiter,asyncRoute(async(req,res)=>{if(!process.env.TELEGRAM_BOT_TOKEN||!process.env.TELEGRAM_ADMIN_CHAT_ID)return res.status(503).json({error:'Registration is temporarily unavailable. Please contact the system provider.'});const {bar_name,owner_name,owner_email,owner_phone,username,password,plan}=req.body; if(!bar_name||!owner_name||!owner_email||!owner_phone||!username||!password||password.length<10||!['monthly','yearly'].includes(plan))return res.status(400).json({error:'Complete all fields. Password must be at least 10 characters.'});const slug=String(bar_name).toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,45)+'-'+crypto.randomBytes(2).toString('hex');const hash=await bcrypt.hash(password,10);const q=await pool.query("INSERT INTO tenants(bar_name,slug,owner_name,owner_email,owner_phone,owner_password,owner_username,status,plan) VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8) RETURNING id,bar_name,slug,owner_name,owner_email,owner_phone,plan",[bar_name.trim(),slug,owner_name.trim(),owner_email.trim().toLowerCase(),owner_phone.trim(),hash,username.trim(),plan]);const t=q.rows[0];await telegramSend(`🆕 NEW BAR REGISTRATION\nBar: ${t.bar_name}\nOwner: ${t.owner_name}\nEmail: ${t.owner_email}\nPhone: ${t.owner_phone}\nRequested plan: ${t.plan}\nLink after approval: ${process.env.APP_BASE_URL||''}/bar/${t.slug}`,{inline_keyboard:[[{text:'Approve monthly — KSh 8,000',callback_data:`approve:${t.id}:monthly`},{text:'Approve yearly — KSh 96,000',callback_data:`approve:${t.id}:yearly`}],[{text:'Reject',callback_data:`reject:${t.id}`}]]});res.status(201).json({ok:true,message:'Registration submitted. Your bar will be activated after provider approval.',slug:t.slug,bar_url:`${process.env.APP_BASE_URL||''}/bar/${t.slug}`});}));
app.get('/bar/:slug',(req,res)=>{const html=fs.readFileSync(path.join(__dirname,'public','index.html'),'utf8').replace('href="/manifest.webmanifest"',`href="/api/app-manifest?slug=${encodeURIComponent(req.params.slug)}"`);res.type('html').send(html)});
app.get('/api/app-manifest',asyncRoute(async(req,res)=>{const slug=String(req.query.slug||'my-bar');const q=await pool.query('SELECT bar_name,slug FROM tenants WHERE slug=$1',[slug]);if(!q.rowCount)return res.status(404).json({error:'Bar not found'});const t=q.rows[0];res.type('application/manifest+json').json({name:`${t.bar_name} Management`,short_name:t.bar_name.slice(0,18),start_url:`/bar/${t.slug}`,scope:'/',display:'standalone',background_color:'#f4f7fb',theme_color:'#123a63',icons:[{src:'/icon-192.png',sizes:'192x192',type:'image/png'},{src:'/icon-512.png',sizes:'512x512',type:'image/png'}]});}));
app.get('/api/subscription',auth,asyncRoute(async(req,res)=>{const q=await pool.query('SELECT bar_name,slug,status,plan,subscription_expires_at FROM tenants WHERE id=$1',[req.session.user.tenant_id]);res.json(q.rows[0]||{});}));
async function telegramApi(method,payload){
 if(!process.env.TELEGRAM_BOT_TOKEN)throw new Error('TELEGRAM_BOT_TOKEN is not configured');
 const response=await fetch(`https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/${method}`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});
 const data=await response.json().catch(()=>({}));
 if(!response.ok||!data.ok)throw new Error(data.description||`Telegram ${method} failed (${response.status})`);
 return data.result;
}
async function registerTelegramWebhook(){
 const token=process.env.TELEGRAM_BOT_TOKEN;
 const secret=process.env.TELEGRAM_WEBHOOK_SECRET;
 const base=(process.env.APP_BASE_URL||process.env.RENDER_EXTERNAL_URL||'').replace(/\/$/,'');
 if(!token||!secret||!base){
  console.warn('Telegram webhook auto-registration skipped: set TELEGRAM_BOT_TOKEN, TELEGRAM_WEBHOOK_SECRET, and APP_BASE_URL (or RENDER_EXTERNAL_URL).');
  return;
 }
 const url=`${base}/telegram/webhook/${secret}`;
 try{
  const result=await telegramApi('setWebhook',{url,allowed_updates:['message','callback_query']});
  console.log('Telegram webhook registered:',url,'pending updates:',result.pending_update_count??'unknown');
 }catch(e){console.error('Telegram webhook auto-registration failed:',e.message);}
}
async function telegramSendTo(chat_id,text,reply_markup){
 if(!chat_id)throw new Error('Telegram destination chat ID is missing');
 const payload={chat_id,text};if(reply_markup)payload.reply_markup=reply_markup;
 try{return await telegramApi('sendMessage',payload)}catch(e){console.error('Telegram sendMessage failed:',e.message);throw e;}
}
async function telegramSend(text,reply_markup){return telegramSendTo(process.env.TELEGRAM_ADMIN_CHAT_ID,text,reply_markup)}
async function approveTenant(id,plan){
 if(!/^\d+$/.test(String(id))||!['monthly','yearly'].includes(plan))return {ok:false,message:'Invalid registration or subscription plan.'};
 const client=await rawConnect();
 try{
  await client.query('BEGIN');
  const found=await client.query("SELECT * FROM tenants WHERE id=$1 AND status='pending' FOR UPDATE",[id]);
  if(!found.rowCount){await client.query('ROLLBACK');return {ok:false,message:'Registration was already processed or not found.'};}
  const t=found.rows[0],months=plan==='yearly'?12:1,amount=plan==='yearly'?96000:8000,expiry=new Date();expiry.setMonth(expiry.getMonth()+months);
  const token=crypto.randomBytes(16).toString('hex');
  const changed=await client.query("UPDATE tenants SET status='active',plan=$2,subscription_expires_at=$3,approved_at=NOW(),telegram_link_token=$4 WHERE id=$1 AND status='pending' RETURNING id",[id,plan,expiry,token]);
  if(!changed.rowCount){await client.query('ROLLBACK');return {ok:false,message:'Registration was already processed.'};}
  await client.query("SELECT set_config('app.tenant_id',$1,true)",[String(id)]);
  await client.query("INSERT INTO users(tenant_id,username,password,full_name,role,active) VALUES($1,$2,$3,$4,'admin',true)",[id,t.owner_username,t.owner_password,t.owner_name]);
  await client.query("INSERT INTO business_settings(tenant_id,key,value) VALUES($1,'business_name',$2),($1,'business_phone',$3),($1,'business_address',''),($1,'currency','KES') ON CONFLICT(tenant_id,key) DO UPDATE SET value=EXCLUDED.value",[id,t.bar_name,t.owner_phone]);
  await client.query("INSERT INTO subscription_events(tenant_id,action,plan,amount,period_start,period_end,notes) VALUES($1,'approved',$2,$3,NOW(),$4,'Approved in Telegram')",[id,plan,amount,expiry]);
  await client.query('COMMIT');return {ok:true,tenant:t,expiry,token};
 }catch(e){try{await client.query('ROLLBACK')}catch{}throw e;}finally{client.release();}
}
app.post('/telegram/webhook/:secret',async(req,res)=>{
 if(!process.env.TELEGRAM_WEBHOOK_SECRET||req.params.secret!==process.env.TELEGRAM_WEBHOOK_SECRET)return res.sendStatus(404);
 const update=req.body||{};
 // Always return 200 to Telegram after accepting an update; log processing errors locally.
 res.sendStatus(200);
 if(update.callback_query){
  const cb=update.callback_query,chatId=String(cb.message?.chat?.id||'');
  try{await telegramApi('answerCallbackQuery',{callback_query_id:cb.id,text:'Processing your request…'});}catch(e){console.error('answerCallbackQuery failed:',e.message);}
  if(chatId!==String(process.env.TELEGRAM_ADMIN_CHAT_ID)){console.warn('Rejected callback from non-admin chat:',chatId);return;}
  const [action,id,plan]=String(cb.data||'').split(':');
  try{
   if(action==='approve'){
    const result=await approveTenant(id,plan);
    if(!result.ok){await telegramSend(result.message);return;}
    const t=result.tenant;
    await telegramSend(`✅ REGISTRATION APPROVED\nBar: ${t.bar_name}\nOwner: ${t.owner_name}\nUsername: ${t.owner_username}\nPlan: ${plan} — KSh ${plan==='yearly'?96000:8000}\nExpires: ${result.expiry.toDateString()}\nBar link: ${process.env.APP_BASE_URL||''}/bar/${t.slug}\nOwner Telegram link: https://t.me/${process.env.TELEGRAM_BOT_USERNAME||'YOUR_BOT_USERNAME'}?start=${result.token}\nThe owner should sign in using the username and password created during registration.`);
   }else if(action==='reject'){
    if(!/^\d+$/.test(String(id||'')))throw new Error('Invalid registration ID.');
    const q=await pool.query("UPDATE tenants SET status='rejected' WHERE id=$1 AND status='pending' RETURNING bar_name",[id]);
    await telegramSend(q.rowCount?`❌ Registration rejected: ${q.rows[0].bar_name} (ID ${id}).`:`Registration ${id} was already processed or not found.`);
   }else if(action==='credit'){
    if(!/^\d+$/.test(String(id||'')))throw new Error('Invalid bar ID.');
    await creditTenant(id,plan,chatId);
   }else{await telegramSend('Unknown button action.');}
   if(cb.message?.message_id)await telegramApi('editMessageReplyMarkup',{chat_id:chatId,message_id:cb.message.message_id,reply_markup:{inline_keyboard:[]}});
  }catch(e){console.error('Telegram button processing failed:',e);try{await telegramSend(`❌ Button action failed: ${e.message}`);}catch(sendError){console.error('Could not notify admin:',sendError.message);}}
  return;
 }
 if(update.message?.text){
  const m=update.message,chat=String(m.chat.id),txt=m.text.trim();
  try{
   if(txt.startsWith('/start ')){
    const token=txt.split(/\s+/)[1];
    const linked=await pool.query("UPDATE tenants SET telegram_chat_id=$1 WHERE telegram_link_token=$2 AND status='active' RETURNING bar_name,subscription_expires_at",[chat,token]);
    await telegramSendTo(chat,linked.rowCount?`Telegram linked to ${linked.rows[0].bar_name}. You will receive subscription reminders here.`:'This link is invalid or has already been used.');
   }else if(chat===String(process.env.TELEGRAM_ADMIN_CHAT_ID)){
    if(txt==='/start'||txt==='/help')await telegramSend('/pending — list pending registrations\n/bars — list registered bars\n/credit BAR_SLUG monthly|yearly — credit subscription\n/suspend BAR_SLUG — suspend\n/activate BAR_SLUG — reactivate');
    else if(txt==='/pending'){
     const q=await pool.query("SELECT id,bar_name,owner_name,plan FROM tenants WHERE status='pending' ORDER BY created_at");
     await telegramSend(q.rows.map(x=>`#${x.id} ${x.bar_name} — ${x.owner_name} (${x.plan})`).join('\n')||'No pending registrations.');
    }else if(txt==='/bars'){
     const q=await pool.query("SELECT bar_name,slug,status,plan,subscription_expires_at FROM tenants ORDER BY created_at DESC LIMIT 50");
     await telegramSend(q.rows.map(x=>`${x.bar_name} | ${x.status} | ${x.plan||'-'} | ${x.subscription_expires_at||'-'}\n${process.env.APP_BASE_URL||''}/bar/${x.slug}`).join('\n\n')||'No bars yet.');
    }else if(txt.startsWith('/credit ')){
     const [,slug,plan='monthly']=txt.split(/\s+/),q=await pool.query('SELECT id FROM tenants WHERE slug=$1',[slug]);
     if(q.rowCount)await creditTenant(q.rows[0].id,plan,chat);else await telegramSend('Bar slug not found.');
    }else if(txt.startsWith('/suspend ')){
     const slug=txt.split(/\s+/)[1],q=await pool.query("UPDATE tenants SET status='suspended' WHERE slug=$1 RETURNING bar_name",[slug]);await telegramSend(q.rowCount?`Suspended: ${q.rows[0].bar_name}`:'Bar not found.');
    }else if(txt.startsWith('/activate ')){
     const slug=txt.split(/\s+/)[1],q=await pool.query("UPDATE tenants SET status='active' WHERE slug=$1 RETURNING bar_name",[slug]);await telegramSend(q.rowCount?`Reactivated: ${q.rows[0].bar_name}`:'Bar not found.');
    }
   }
  }catch(e){console.error('Telegram message processing failed:',e);if(chat===String(process.env.TELEGRAM_ADMIN_CHAT_ID)){try{await telegramSend(`❌ Command failed: ${e.message}`);}catch{}}}
 }
});
// Daily expiry scan. In-app access shows expiry; provider receives a Telegram alert.
async function expiryScan(){try{const q=await pool.query("UPDATE tenants SET last_reminder_for=subscription_expires_at::date WHERE status='active' AND subscription_expires_at::date=CURRENT_DATE+7 AND (last_reminder_for IS NULL OR last_reminder_for<>subscription_expires_at::date) RETURNING id,bar_name,slug,subscription_expires_at");for(const t of q.rows){const msg=`⏰ Your ${t.bar_name} management subscription expires in 7 days. Please contact your provider to renew.`;await telegramSend(`⏰ EXPIRY IN 7 DAYS\n${t.bar_name}\n${process.env.APP_BASE_URL||''}/bar/${t.slug}\nExpiry: ${new Date(t.subscription_expires_at).toDateString()}`);const owner=(await pool.query('SELECT telegram_chat_id FROM tenants WHERE id=$1',[t.id])).rows[0]?.telegram_chat_id;if(owner)await telegramSendTo(owner,msg);}const expired=await pool.query("UPDATE tenants SET status='expired' WHERE status='active' AND subscription_expires_at<NOW() RETURNING bar_name,slug");for(const t of expired.rows)await telegramSend(`🔒 SUBSCRIPTION EXPIRED\n${t.bar_name} (${t.slug})`)}catch(e){console.error('Expiry scan failed',e.message)}}
setInterval(expiryScan,60*60*1000);

app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,req,res,next)=>{console.error(err);res.status(400).json({error:err.message||'Request failed'});});
const port=process.env.PORT||10000;
init().then(async()=>{await registerTelegramWebhook();expiryScan();app.listen(port,()=>console.log('Bar system running on '+port))}).catch(e=>{console.error('Startup failed',e);process.exit(1);});
