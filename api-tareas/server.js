const express = require('express');
const fs = require('fs').promises;
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const app = express();

app.use(express.json());

const TAREAS_FILE = './tareas.json';
const USUARIOS_FILE = './usuarios.json';
const SECRET_KEY = "mi_clave_secreta_super_pro"; // En producción usa .env

// --- FUNCIONES AUXILIARES (MANEJO DE ARCHIVOS) ---
async function leerArchivo(path) {
    try {
        const data = await fs.readFile(path, 'utf8');
        return JSON.parse(data);
    } catch (error) {
        return []; // Si el archivo no existe, devuelve lista vacía
    }
}

async function escribirArchivo(path, data) {
    await fs.writeFile(path, JSON.stringify(data, null, 2));
}

// --- MIDDLEWARE DE AUTENTICACIÓN ---
const authMiddleware = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ msg: "Acceso denegado. No hay token." });

    try {
        const verificado = jwt.verify(token, SECRET_KEY);
        req.user = verificado;
        next();
    } catch (err) {
        res.status(400).json({ msg: "Token no válido" });
    }
};

// --- RUTAS DE AUTENTICACIÓN ---

// Registro
app.post('/register', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const usuarios = await leerArchivo(USUARIOS_FILE);
        
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        
        const nuevoUsuario = { id: Date.now(), username, password: hashedPassword };
        usuarios.push(nuevoUsuario);
        
        await escribirArchivo(USUARIOS_FILE, usuarios);
        res.status(201).json({ msg: "Usuario registrado con éxito" });
    } catch (err) { next(err); }
});

// Login
app.post('/login', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const usuarios = await leerArchivo(USUARIOS_FILE);
        const usuario = usuarios.find(u => u.username === username);

        if (!usuario || !(await bcrypt.compare(password, usuario.password))) {
            return res.status(400).json({ msg: "Credenciales incorrectas" });
        }

        const token = jwt.sign({ id: usuario.id }, SECRET_KEY, { expiresIn: '1h' });
        res.json({ token });
    } catch (err) { next(err); }
});

// --- RUTAS DE TAREAS (CRUD) ---

// GET /tareas - Obtener todas
app.get('/tareas', authMiddleware, async (req, res, next) => {
    try {
        const tareas = await leerArchivo(TAREAS_FILE);
        res.json(tareas);
    } catch (err) { next(err); }
});

// POST /tareas - Crear
app.post('/tareas', authMiddleware, async (req, res, next) => {
    try {
        const { title, description } = req.body;
        const tareas = await leerArchivo(TAREAS_FILE);
        
        const nuevaTarea = { id: Date.now(), title, description, userId: req.user.id };
        tareas.push(nuevaTarea);
        
        await escribirArchivo(TAREAS_FILE, tareas);
        res.status(201).json(nuevaTarea);
    } catch (err) { next(err); }
});

// PUT /tareas/:id - Actualizar
app.put('/tareas/:id', authMiddleware, async (req, res, next) => {
    try {
        const tareas = await leerArchivo(TAREAS_FILE);
        const index = tareas.findIndex(t => t.id == req.params.id);
        
        if (index === -1) return res.status(404).json({ msg: "Tarea no encontrada" });

        tareas[index] = { ...tareas[index], ...req.body };
        await escribirArchivo(TAREAS_FILE, tareas);
        res.json(tareas[index]);
    } catch (err) { next(err); }
});

// DELETE /tareas/:id - Eliminar
app.delete('/tareas/:id', authMiddleware, async (req, res, next) => {
    try {
        let tareas = await leerArchivo(TAREAS_FILE);
        tareas = tareas.filter(t => t.id != req.params.id);
        
        await escribirArchivo(TAREAS_FILE, tareas);
        res.json({ msg: "Tarea eliminada" });
    } catch (err) { next(err); }
});

// --- MIDDLEWARE DE MANEJO DE ERRORES ---
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).json({ msg: "Algo salió mal en el servidor", error: err.message });
});

app.listen(3000, () => console.log('Servidor en http://localhost:3000'));