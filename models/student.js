const mongoose = require('mongoose');
const Counter = require('./counter');

const studentSchema = new mongoose.Schema(
    {
        custom_id: String,
        fullname: String,
        email: String,
        age: Number,
        course: String,
        password: String,
        timestamp: Date
    }, {collection: 'students'}
);

// Auto-generate custom_id
studentSchema.pre('save', async function (next) {
  if (this.isNew) {
    const counter = await Counter.findOneAndUpdate(
      { name: 'user' },
      { $inc: { seq: 1 } },
      { new: true, upsert: true }
    );
    this.custom_id = `student_mkv_${counter.seq.toString().padStart(3, '0')}`;
  }
  next();
});

const model = mongoose.model('Student', studentSchema);
module.exports = model;