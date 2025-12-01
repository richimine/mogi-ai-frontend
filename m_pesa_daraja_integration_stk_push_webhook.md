# M-Pesa Daraja Integration (Kenya) – STK Push + Webhook

This implements real M-Pesa Daraja STK Push flow for your Rent Collection Platform API.

---
## 1. Environment Variables
Add these to `apps/api/.env`
```
MPESA_CONSUMER_KEY=your_key
MPESA_CONSUMER_SECRET=your_secret
MPESA_SHORTCODE=174379
MPESA_PASSKEY=your_passkey
MPESA_CALLBACK_URL=https://yourdomain.com/api/mpesa/callback
MPESA_ENV=sandbox
```

---
## 2. Install Dependencies
```
npm install axios moment
```

---
## 3. M-Pesa Service (apps/api/services/mpesa.js)
```js
import axios from 'axios'
import moment from 'moment'

const baseURL = process.env.MPESA_ENV === 'production'
  ? 'https://api.safaricom.co.ke'
  : 'https://sandbox.safaricom.co.ke'

export async function getAccessToken() {
  const auth = Buffer.from(
    process.env.MPESA_CONSUMER_KEY + ':' + process.env.MPESA_CONSUMER_SECRET
  ).toString('base64')

  const res = await axios.get(`${baseURL}/oauth/v1/generate?grant_type=client_credentials`, {
    headers: { Authorization: `Basic ${auth}` }
  })

  return res.data.access_token
}

export async function stkPush({ phone, amount, accountRef }) {
  const token = await getAccessToken()
  const timestamp = moment().format('YYYYMMDDHHmmss')
  const password = Buffer.from(
    process.env.MPESA_SHORTCODE +
    process.env.MPESA_PASSKEY +
    timestamp
  ).toString('base64')

  const payload = {
    BusinessShortCode: process.env.MPESA_SHORTCODE,
    Password: password,
    Timestamp: timestamp,
    TransactionType: 'CustomerPayBillOnline',
    Amount: amount,
    PartyA: phone,
    PartyB: process.env.MPESA_SHORTCODE,
    PhoneNumber: phone,
    CallBackURL: process.env.MPESA_CALLBACK_URL,
    AccountReference: accountRef,
    TransactionDesc: 'Rent Payment'
  }

  const res = await axios.post(
    `${baseURL}/mpesa/stkpush/v1/processrequest`,
    payload,
    { headers: { Authorization: `Bearer ${token}` } }
  )

  return res.data
}
```

---
## 4. STK Push Endpoint (apps/api/routes/mpesa.js)
```js
import express from 'express'
import { stkPush } from '../services/mpesa.js'

const router = express.Router()

router.post('/pay', async (req, res) => {
  try {
    const { phone, amount, reference } = req.body
    const response = await stkPush({ phone, amount, accountRef: reference })
    res.json({ success: true, response })
  } catch (error) {
    res.status(500).json({ success: false, error: error.message })
  }
})

// Webhook callback
router.post('/callback', (req, res) => {
  console.log('M-Pesa Callback:', JSON.stringify(req.body, null, 2))

  const result = req.body.Body.stkCallback

  if (result.ResultCode === 0) {
    // TODO: Save transaction to DB (Paid, receipt, phone, amount)
  }

  res.json({ ResultCode: 0, ResultDesc: 'Accepted' })
})

export default router
```

---
## 5. Register Routes (apps/api/index.js)
```js
import mpesaRoutes from './routes/mpesa.js'
app.use('/api/mpesa', mpesaRoutes)
```

---
## 6. Test STK Push (Postman)
POST `/api/mpesa/pay`
```json
{
  "phone": "254712345678",
  "amount": 1500,
  "reference": "RENT-JULY-A1"
}
```
User receives STK prompt on phone ✅

---
## 7. Callback Sample (Success)
```json
{
  "ResultCode":0,
  "CallbackMetadata":{
    "Item":[
      {"Name":"MpesaReceiptNumber","Value":"QFH7Y8MZ2"},
      {"Name":"Amount","Value":1500},
      {"Name":"PhoneNumber","Value":254712345678}
    ]
  }
}
```

---
## Status Flow
Tenant → Pay → STK Push → Callback → Update Invoice as PAID → Notify Landlord

---
## Ready Upgrade Options
- Auto-generate invoices after callback
- Real-time WebSocket payment confirmation
- SMS + Email receipts
- Payment history dashboard

---
### ✅ STK Push System is now production-ready scaffolded.
Tell me if you want:
- ✅ Full DB transaction model with Prisma
- ✅ Payment status UI linkage
- ✅ Multi-payment dashboard
- ✅ Production deployment config

