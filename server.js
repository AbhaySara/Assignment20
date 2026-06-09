const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const bodyParser = require('body-parser');

const User = require('./models/User');
const verifyToken = require('./middleware/verifyToken');

const app = express();

app.use(cors());
app.use(bodyParser.json());

mongoose.connect(
    'mongodb://127.0.0.1:27017/jwtdb'
)
.then(() => console.log('MongoDB Connected'))
.catch(err => console.log(err));




app.post('/register', async (req, res) => {

    try {

        const { name, email, password } = req.body;

        const hashedPassword =
            await bcrypt.hash(password, 10);

        const user = new User({
            name,
            email,
            password: hashedPassword
        });

        await user.save();

        res.json({
            message: 'User Registered Successfully'
        });

    } catch (error) {

        res.status(500).json({
            message: error.message
        });

    }

});




app.post('/login', async (req, res) => {

    try {

        const { email, password } = req.body;

        const user =
            await User.findOne({ email });

        if (!user) {
            return res.status(404).json({
                message: 'User Not Found'
            });
        }

        const validPassword =
            await bcrypt.compare(
                password,
                user.password
            );

        if (!validPassword) {
            return res.status(401).json({
                message: 'Invalid Password'
            });
        }

        const token = jwt.sign(
            { id: user._id },
            'secretkey',
            { expiresIn: '1h' }
        );

        res.json({
            token
        });

    } catch (error) {

        res.status(500).json({
            message: error.message
        });

    }

});
app.get('/profile',
    verifyToken,
    (req, res) => {

        res.json({
            message: 'Protected Data',
            user: req.user
        });

    }
);
app.get('/', (req, res) => {
  res.send('JWT Authentication Backend Running');
});

app.listen(5000, () => {

    console.log(
        'Server Running On Port 5000'
    );

});