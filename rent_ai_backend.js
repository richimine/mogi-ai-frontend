// server.js — Complete Auth + Roles + M-Pesa STK Push + Callback Integration
// -----------------------------
// REQUIREMENTS
// npm install express mongoose bcrypt jsonwebtoken axios dotenv
// -----------------------------

import express from 'express'
import mongoose from 'mongoose'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import axios from 'axios'
import dotenv from 'dotenv'
dotenv.config()

const app = express()
app.use(express.json())

//----------------------------------
// DATABASE CONNECTION
//----------------------------------
mongoose.connect(process.env.MONGO_URI)
console.log('MongoDB connected')

//----------------------------------
// USER MODEL (Admin, Landlord, Tenant)
//----------------------------------
const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String,
  role: { type: String, enum: ['admin', 'landlord', 'tenant'], default: 'tenant' },
  landlord: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }, // tenant belongs to landlord
  approved: { type: Boolean, default: false } // landlords must be approved by admin
})

const User = mongoose.model('User', userSchema)

//----------------------------------
// PAYMENT MODELS
//----------------------------------
const paymentRequestSchema = new mongoose.Schema({
  tenant: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  amount: Number,
  phone: String,
  checkoutId: String,
  status: { type: String, default: 'Pending' }
})
const PaymentRequest = mongoose.model('PaymentRequest', paymentRequestSchema)

const paymentSchema = new mongoose.Schema({
  tenant: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  amount: Number,
  mpesaReceipt: String,
  phone: String,
  date: { type: Date, default: Date.now }
})
const Payment = mongoose.model('Payment', paymentSchema)

//----------------------------------
// MIDDLEWARE — AUTH
//----------------------------------
const auth = (roles = []) => {
  return (req, res, next) => {
    try {
      const token = req.headers.authorization?.split(' ')[1]
      if (!token) return res.status(401).json({ message: 'No token' })
      const decoded = jwt.verify(token, process.env.JWT_SECRET)
      if (!roles.includes(decoded.role) && roles.length > 0) {
        return res.status(403).json({ message: 'Forbidden' })
      }
      req.user = decoded
      next()
    } catch (e) {
      res.status(401).json({ message: 'Invalid token' })
    }
  }
}

//----------------------------------
// REGISTER
//----------------------------------
app.post('/auth/register', async (req, res) => {
  try {
    const { name, email, password, role, landlord } = req.body
    const hash = await bcrypt.hash(password, 10)

    const user = await User.create({ name, email, password: hash, role, landlord })
    res.json(user)
  } catch (e) {
    res.status(400).json({ error: e.message })
  }
})

//----------------------------------
// LOGIN
//----------------------------------
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body
  const user = await User.findOne({ email })
  if (!user) return res.status(400).json({ message: 'User not found' })

  const ok = await bcrypt.compare(password, user.password)
  if (!ok) return res.status(400).json({ message: 'Wrong password' })

  const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET)
  res.json({ token, role: user.role })
})

//----------------------------------
// ADMIN — APPROVE LANDLORD
//----------------------------------
app.post('/admin/approve/:id', auth(['admin']), async (req, res) => {
  await User.findByIdAndUpdate(req.params.id, { approved: true })
  res.json({ message: 'Landlord approved' })
})

//----------------------------------
// LANDLORD — REGISTER TENANT
//----------------------------------
app.post('/landlord/register-tenant', auth(['landlord']), async (req, res) => {
  const { name, email, phone, password } = req.body
  const hash = await bcrypt.hash(password, 10)

  const tenant = await User.create({
    name,
    email,
    password: hash,
    role: 'tenant',
    landlord: req.user.id
  })

  res.json(tenant)
})

//----------------------------------
// GET ACCESS TOKEN (M-Pesa)
//----------------------------------
async function getAccessToken() {
  const { data } = await axios.get(
    'https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials',
    {
      auth: {
        username: process.env.DARAJA_KEY,
        password: process.env.DARAJA_SECRET
      }
    }
  )
  return data.access_token
}

//----------------------------------
// STK PUSH INITIATION
//----------------------------------
app.post('/payments/stk', auth(['tenant']), async (req, res) => {
  const { amount, phone } = req.body
  const tenant = req.user.id

  const accessToken = await getAccessToken()
  const timestamp = new Date().toISOString().replace(/[-:T.Z]/g, '').slice(0, 14)
  const password = Buffer.from(process.env.SHORTCODE + process.env.PASSKEY + timestamp).toString('base64')

  const stk = await axios.post(
    'https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest',
    {
      BusinessShortCode: process.env.SHORTCODE,
      Password: password,
      Timestamp: timestamp,
      TransactionType: 'CustomerPayBillOnline',
      Amount: amount,
      PartyA: phone,
      PartyB: process.env.SHORTCODE,
      PhoneNumber: phone,
      CallBackURL: process.env.CALLBACK_URL,
      AccountReference: 'RENT',
      TransactionDesc: 'Rent Payment'
    },
    { headers: { Authorization: `Bearer ${accessToken}` } }
  )

  await PaymentRequest.create({
    tenant,
    amount,
    phone,
    checkoutId: stk.data.CheckoutRequestID,
    status: 'Pending'
  })

  res.json({ message: 'STK Push sent', checkoutId: stk.data.CheckoutRequestID })
})

//----------------------------------
// CALLBACK
//----------------------------------
app.post('/payments/callback', async (req, res) => {
  const body = req.body
  const callback = body.Body.stkCallback

  const checkoutId = callback.CheckoutRequestID
  const resultCode = callback.ResultCode

  const requestRecord = await PaymentRequest.findOne({ checkoutId })

  if (!requestRecord) return res.status(200).send('OK')

  if (resultCode !== 0) {
    requestRecord.status = 'Failed'
    await requestRecord.save()
    return res.status(200).send('OK')
  }

  const meta = callback.CallbackMetadata.Item
  const amount = meta.find(i => i.Name === 'Amount').Value
  const phone = meta.find(i => i.Name === 'PhoneNumber').Value
  const receipt = meta.find(i => i.Name === 'MpesaReceiptNumber').Value

  await Payment.create({
    tenant: requestRecord.tenant,
    amount,
    phone,
    mpesaReceipt: receipt
  })

  requestRecord.status = 'Completed'
  await requestRecord.save()

  res.status(200).send('OK')
})

//----------------------------------
// SERVER
//----------------------------------
app.listen(process.env.PORT || 5000, () => console.log('Server running'))
