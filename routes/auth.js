const express = require('express');
const route = express.Router();
const bcrypt = require('bcryptjs');
const check_jwt_token = require('../middleware/user_auth');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const User = require('../models/user');

//endpoints

//to signup
route.post('/signup', async (req, res) => {
    const { fullname, email, password, admin_key } = req.body;

    //check for the required fields
    if (!fullname || !email || !password || !admin_key) {
        return res.status(400).send({ 'status': 'error', msg: 'All details must be inputed' })
    };

    //check if the email matches the correct format
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).send({ status: 'error', msg: 'Invalid email format' });
    };

    if (password.length < 8) {
        return res.status(400).send({ status: 'error', msg: "Password must be at least 8 characters long" });
    };
    // Password strength check: must contain letters, numbers, and special characters
    const has_letter = /[a-zA-Z]/.test(password);
    const has_number = /[0-9]/.test(password);
    const has_special = /[^a-zA-Z0-9]/.test(password);
    if (!(has_letter && has_number && has_special)) {
        console.log("Password weak, you are advised to set a password with letters, numbers and special characters")
    }

    //check for admin key in case of admin signup
    if (admin_key !== process.env.ADMIN_SECRET_KEY) {
        return res.status(401).send({ status: 'error', msg: "You are not authorized to sign up" });
    }

    try {
        //check if a user with this email already exists
        const match = await User.findOne({ email: email }).lean();
        if (match) {
            return res.status(400).send({ status: 'error', msg: 'User with this email already exists' });
        }

        //create a user object
        const user = new User();
        user.fullname = fullname;
        user.email = email;
        user.password = await bcrypt.hash(password, 10);
        user.role = "admin";
        user.is_online = true;
        user.timestamp = Date.now();

        //save user document
        await user.save();

        const token = jwt.sign(
            { user_id: user._id, email: email, role: user.role },
            process.env.JWT_SECRET_KEY,
            { expiresIn: '1d' }
        );

        return res.status(201).send({ status: 'created', msg: "Account creation successful", token });
    } catch (e) {
        console.error("Account creation failed ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});


//to login
route.put('/login', async (req, res) => {
    const { email, password } = req.body;

    //check for the required fields
    if (!email || !password) {
        return res.status(400).send({ 'status': 'error', msg: 'All details must be inputed' })
    }

    try {
        //check if a user with this email exists
        const user = await User.findOne({ email: email }).select('fullname password role').lean();
        if (!user) {
            return res.status(400).send({ status: 'error', msg: 'Invalid email or password' });
        }

        //check if the password is correct
        if (await bcrypt.compare(password, user.password)) {
            // update user document
            await User.updateOne({ email: email }, { is_online: true }, { password: 0 }).lean();
            const token = jwt.sign(
                { user_id: user._id, email: email, role: user.role },
                process.env.JWT_SECRET_KEY,
                { expiresIn: '1d' }
            );
            return res.status(200).send({ status: 'ok', msg: 'Successful login', token });

        }

        return res.status(400).send({ status: 'error', msg: 'incorrect email or password' });

    } catch (e) {
        console.error("Error logging in ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});



//to change your password
route.put('/change_password', check_jwt_token, async (req, res) => {
    const { user_id } = req.user;
    const { oldpass, newpass, confirm } = req.body;

    //check if all fields are entered
    if (!oldpass || !newpass || !confirm)
        return res.status(400).send({ 'status': 'error', msg: 'All details must be inputed' });

    //check for the user
    const user = await User.findById(user_id).lean();
    if (!user) { return res.status(404).send({ 'status': 'error', msg: "Not found" }) };

    //check if the old password matches
    if (await bcrypt.compare(oldpass, user.password) !== true) {
        return res.status(400).send({ 'status': 'error', msg: "Incorrect Password" })
    }

    //check if the new passwords entered match
    if (newpass !== confirm) { return res.status(400).send({ 'status': 'error', msg: 'Passwords must match' }) };

    try {
        //to change password
        const en_pass = await bcrypt.hash(newpass, 10);
        await User.updateOne({ _id: user_id }, { password: en_pass }, { password: 0 });

        return res.status(200).send({ status: 'ok', msg: 'Password successfully reset' })
    } catch (e) {
        console.error("Some error occurred ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});



//to logout
route.put('/logout', check_jwt_token, async (req, res) => {
    const { user_id } = req.user;
    try {
        //check if a user with the id exists and log them out
        await User.updateOne({ _id: user_id }, { is_online: false });
        return res.status(200).send({ status: 'ok', msg: 'Successful logout' });
    } catch (e) {
        console.error("Some error occurred ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});

module.exports = route;