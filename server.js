const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const fs = require('fs-extra');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'replace-me-with-secure-secret-in-prod';

// ensure data folders/files
const DATA_DIR = path.join(__dirname, 'data');
const UPLOADS_DIR = path.join(__dirname, 'uploads');
fs.ensureDirSync(DATA_DIR);
fs.ensureDirSync(UPLOADS_DIR);

const USERS_FILE = path.join(DATA_DIR, 'users.json');
const PRODUCTS_FILE = path.join(DATA_DIR, 'products.json');

if (!fs.existsSync(USERS_FILE)) fs.writeJsonSync(USERS_FILE, []);
if (!fs.existsSync(PRODUCTS_FILE)) fs.writeJsonSync(PRODUCTS_FILE, []);

// multer setup for uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, UPLOADS_DIR);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname) || '.jpg';
    cb(null, Date.now() + '-' + Math.random().toString(36).slice(2,8) + ext);
  }
});
const upload = multer({ storage });

// middleware
app.use(cors()); // for dev allow all. In prod restrict origin.
app.use(express.json());
app.use('/uploads', express.static(UPLOADS_DIR));

// utility functions
async function readUsers(){ return fs.readJson(USERS_FILE).catch(()=>[]); }
async function writeUsers(users){ return fs.writeJson(USERS_FILE, users, { spaces: 2 }); }
async function readProducts(){ return fs.readJson(PRODUCTS_FILE).catch(()=>[]); }
async function writeProducts(products){ return fs.writeJson(PRODUCTS_FILE, products, { spaces: 2 }); }

// auth helpers
function signToken(payload){ return jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' }); }
function authMiddleware(req, res, next){
  const auth = req.headers.authorization;
  if(!auth) return res.status(401).json({ message: 'Authorization header missing' });
  const parts = auth.split(' ');
  if(parts.length !== 2) return res.status(401).json({ message: 'Invalid Authorization header' });
  const token = parts[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch(err){
    return res.status(401).json({ message: 'Invalid/expired token' });
  }
}

// routes

// health
app.get('/', (req,res)=> res.send({ ok: true, message: 'Farmer Portal API running' }));

// register
app.post('/api/register', async (req,res) => {
  try {
    const { name, email, password } = req.body;
    if(!name || !email || !password) return res.status(400).json({ message: 'name, email, password required' });
    const users = await readUsers();
    const existing = users.find(u => u.email.toLowerCase() === email.toLowerCase());
    if(existing) return res.status(400).json({ message: 'Email already registered' });
    const hashed = await bcrypt.hash(password, 10);
    const newUser = { id: uuidv4(), name, email: email.toLowerCase(), password: hashed, createdAt: Date.now() };
    users.push(newUser);
    await writeUsers(users);
    const token = signToken({ id: newUser.id, email: newUser.email, name: newUser.name });
    // don't send password back
    const { password: _p, ...userSafe } = newUser;
    res.json({ user: userSafe, token });
  } catch(err){
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// login
app.post('/api/login', async (req,res) => {
  try {
    const { email, password } = req.body;
    if(!email || !password) return res.status(400).json({ message: 'email and password required' });
    const users = await readUsers();
    const user = users.find(u => u.email === email.toLowerCase());
    if(!user) return res.status(400).json({ message: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, user.password);
    if(!ok) return res.status(400).json({ message: 'Invalid credentials' });
    const token = signToken({ id: user.id, email: user.email, name: user.name });
    const { password: _p, ...userSafe } = user;
    res.json({ user: userSafe, token });
  } catch(err){
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// get all products (public) - with optional ?owner=true to return only caller's products
app.get('/api/products', async (req,res) => {
  try {
    const products = await readProducts();
    res.json(products);
  } catch(err){
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// get single product
app.get('/api/products/:id', async (req,res) => {
  try {
    const id = req.params.id;
    const products = await readProducts();
    const p = products.find(x => x.id === id);
    if(!p) return res.status(404).json({ message: 'Not found' });
    res.json(p);
  } catch(err){ console.error(err); res.status(500).json({ message: 'Server error' }); }
});

// create product (auth, form-data with optional file 'image')
app.post('/api/products', authMiddleware, upload.single('image'), async (req,res) => {
  try {
    const owner = req.user; // {id, email, name}
    // fields: name, price, stock, description
    const { name, price, stock, description } = req.body;
    if(!name) return res.status(400).json({ message: 'Product name required' });
    const imageUrl = req.file ? `/uploads/${req.file.filename}` : (req.body.imageUrl || '');
    const products = await readProducts();
    const newP = {
      id: uuidv4(),
      ownerId: owner.id,
      ownerName: owner.name,
      name,
      price: Number(price) || 0,
      stock: Number(stock) || 0,
      description: description || '',
      imageUrl,
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
    products.unshift(newP);
    await writeProducts(products);
    res.json(newP);
  } catch(err){ console.error(err); res.status(500).json({ message: 'Server error' }); }
});

// update product (auth + owner)
app.put('/api/products/:id', authMiddleware, upload.single('image'), async (req,res) => {
  try {
    const id = req.params.id;
    const { name, price, stock, description } = req.body;
    const products = await readProducts();
    const idx = products.findIndex(p => p.id === id);
    if(idx === -1) return res.status(404).json({ message: 'Product not found' });
    const p = products[idx];
    if(p.ownerId !== req.user.id) return res.status(403).json({ message: 'Not allowed' });
    // replace image if uploaded
    if(req.file){
      // delete old file (best-effort)
      if(p.imageUrl){
        try { const f = path.join(__dirname, p.imageUrl); if(fs.existsSync(f)) fs.removeSync(f); } catch(e){ console.warn('old image remove failed', e); }
      }
      p.imageUrl = `/uploads/${req.file.filename}`;
    } else if(req.body.imageUrl !== undefined){
      p.imageUrl = req.body.imageUrl;
    }
    if(name !== undefined) p.name = name;
    if(price !== undefined) p.price = Number(price) || 0;
    if(stock !== undefined) p.stock = Number(stock) || 0;
    if(description !== undefined) p.description = description;
    p.updatedAt = Date.now();
    products[idx] = p;
    await writeProducts(products);
    res.json(p);
  } catch(err){ console.error(err); res.status(500).json({ message: 'Server error' }); }
});

// delete product (auth + owner)
app.delete('/api/products/:id', authMiddleware, async (req,res) => {
  try {
    const id = req.params.id;
    const products = await readProducts();
    const idx = products.findIndex(p => p.id === id);
    if(idx === -1) return res.status(404).json({ message: 'Product not found' });
    const p = products[idx];
    if(p.ownerId !== req.user.id) return res.status(403).json({ message: 'Not allowed' });
    // delete image file if present
    if(p.imageUrl){
      try { const f = path.join(__dirname, p.imageUrl); if(fs.existsSync(f)) fs.removeSync(f); } catch(e){ console.warn('image remove failed', e); }
    }
    products.splice(idx,1);
    await writeProducts(products);
    res.json({ message: 'Deleted' });
  } catch(err){ console.error(err); res.status(500).json({ message: 'Server error' }); }
});

app.listen(PORT, () => {
  console.log('Server running on port', PORT);
  console.log('Uploads available at /uploads/<filename>');
  console.log('Data directory:', DATA_DIR);
});