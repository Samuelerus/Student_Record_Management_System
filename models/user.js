const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
    {
        fullname: String,
        email: String,
        password: String,
        role: {type: String, enum: ["admin"]},
        is_online: Boolean,
        timestamp: String
    }, {collection: 'users'}
);

const model = mongoose.model('User', userSchema);
module.exports = model;