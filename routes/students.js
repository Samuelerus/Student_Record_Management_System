const express = require('express');
const route = express.Router();
const bcrypt = require('bcryptjs');
const check_jwt_token = require('../middleware/user_auth');
require('dotenv').config();


const Student = require('../models/student')

//endpoints

//to add a student
route.post('/add', check_jwt_token, async (req, res) => {
    const { role } = req.user;
    const { name, email, age, course, password } = req.body;

    //check if all the required fields were entered
    if (!name || !email || !age || !course || !password) {
        return res.status(400).send({ status: 'error', msg: 'Enter all required fields' })
    }

    if (role !== "admin") {
        return res.status(403).send({ 'status': 'error', msg: 'You are not authorized to perform this task' })
    }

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

    try {
        //add a student
        const student = new Student();
        student.fullname = name;
        student.email = email;
        student.age = age;
        student.course = course;
        student.password = await bcrypt.hash(password, 10);
        student.timestamp = Date.now();

        await student.save();

        return res.status(201).send({ status: 'created', msg: 'Student added successfully', student });
    } catch (e) {
        console.error("Error adding student ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});

//get all students
route.get('/get_students', check_jwt_token, async (req, res) => {
    const { role } = req.user;

    if (role !== "admin") {
        return res.status(403).send({ 'status': 'error', msg: 'You are not authorized to perform this task' })
    }

    try {
        //find all students
        const students = await Student.find({}).lean();
        let count = students.length;
        let msg = `Success, ${count} results found`;
        if (count === 0) {
            msg = "No students"
            return res.status(204).send({ msg })
        }
        return res.status(200).send({ msg, students })
    } catch (e) {
        console.error("some error occured ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});


//get a student by ID
route.get('/get_by_id/:student_id', check_jwt_token, async (req, res) => {
    const { role } = req.user;
    const { student_id } = req.params;

    if (role !== "admin") {
        return res.status(403).send({ 'status': 'error', msg: 'You are not authorized to perform this task' })
    }

    if (!student_id) {
        return res.status(400).send({ status: 'error', msg: "No id" });
    }

    try {
        //find student
        const student = await Student.findOne({ custom_id: student_id }).lean();

        if (!student) {
            return res.status(404).send({ status: "error", msg: "Student not found" })
        }
        return res.status(200).send({ status: "ok", student })
    } catch (e) {
        console.error("Could not fetch student  ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});



//get student by course offered
route.get('/get_by_course', check_jwt_token, async (req, res) => {
    const { role } = req.user;
    const { course } = req.query;

    if (role !== "admin") {
        return res.status(403).send({ 'status': 'error', msg: 'You are not authorized to perform this task' })
    }

    if (!course) {
        return res.status(400).send({ status: 'error', msg: "No id" });
    }

    try {
        //find students
        const students = await Student.find({ course }).lean();

        if (students.length === 0) {
            return res.status(404).send({ status: "error", msg: "Students not found" })
        }
        return res.status(200).send({ status: "ok", msg: `${students.length} results found`, students })
    } catch (e) {
        console.error("Could not fetch student  ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});




//to update a students info
route.put('/update/:student_id', check_jwt_token, async (req, res) => {
    const { role } = req.user;
    const { student_id } = req.params;
    const { fullname, email, age, course } = req.body;

    if (!req.body || (!fullname && !email && !age && !course)) {
        return res.status(200).send({ status: "ok", msg: "nothing edited" })
    }

    if (role !== "admin") {
        return res.status(403).send({ 'status': 'error', msg: 'You are not authorized to perform this task' })
    }

    if (!student_id) {
        return res.status(400).send({ status: 'error', msg: "No id" });
    }

    try {
        //find student and update info
        const student = await Student.findOne({ custom_id: student_id }).lean();

        if (!student) {
            return res.status(404).send({ status: "error", msg: "Student not found" })
        }

        await Student.updateOne({ custom_id: student_id },
            {
                fullname: fullname || student.fullname,
                email: email || student.email,
                age: age || student.age,
                course: course || student.course
            }
        )

        return res.status(200).send({ status: "ok", msg: "info updated" });
    } catch (e) {
        console.error("some error occured  ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});


//to delete a student
route.delete('/delete/:student_id', check_jwt_token, async (req, res) => {
    const { role } = req.user;
    const { student_id } = req.params;

    if (role !== "admin") {
        return res.status(403).send({ 'status': 'error', msg: 'You are not authorized to perform this task' })
    }

    if (!student_id) {
        return res.status(400).send({ status: 'error', msg: "No id" });
    }

    try {
        //find student and delete their records
        const student = await Student.findOneAndDelete({ custom_id: student_id }).lean();

        if (!student) {
            return res.status(404).send({ status: "error", msg: "Student not found" })
        }

        return res.status(200).send({ status: "ok", msg: `${student.fullname} deleted` });
    } catch (e) {
        console.error("some error occured  ----->>>", e);
        return res.status(500).send({ status: "error", msg: "some error occurred", error: e.msg })
    }
});


module.exports = route;