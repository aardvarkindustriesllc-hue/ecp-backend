const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

app.use(express.json());
app.use(cors());

console.log('Initializing Supabase with URL:', process.env.SUPABASE_URL);
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this';

app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.post('/auth/register', async (req, res) => {
  try {
    console.log('1. Register request received:', { username: req.body.username, email: req.body.email });
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      console.log('2. Missing fields');
      return res.status(400).json({ error: 'Missing fields' });
    }

    console.log('3. Checking for existing user...');
    const { data: existing, error: checkError } = await supabase
      .from('users')
      .select('id')
      .or(`username.eq.${username},email.eq.${email}`);

    console.log('4. Check result:', { existing, checkError });

    if (checkError) {
      console.log('5. Check error:', checkError);
      return res.status(400).json({ error: checkError.message });
    }

    if (existing && existing.length > 0) {
      console.log('6. User already exists');
      return res.status(409).json({ error: 'User already exists' });
    }

    console.log('7. Hashing password...');
    const hashedPassword = await bcrypt.hash(password, 10);

    console.log('8. Inserting new user...');
    const { data: newUser, error: insertError } = await supabase
      .from('users')
      .insert([{ username, email, password_hash: hashedPassword }])
      .select()
      .single();

    console.log('9. Insert result:', { newUser, insertError });

    if (insertError) {
      console.log('10. Insert error:', insertError);
      return res.status(400).json({ error: insertError.message });
    }

    console.log('11. Creating JWT token...');
    const token = jwt.sign({ id: newUser.id, email: newUser.email }, JWT_SECRET, { expiresIn: '30d' });

    console.log('12. Sending success response');
    res.json({ message: 'User registered successfully', token, user: newUser });
  } catch (err) {
    console.error('ERROR in register:', err.message);
    res.status(500).json({ error: err.message });
  }
});

app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('email', email)
      .single();

    if (error || !user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const passwordMatch = await bcrypt.compare(password, user.password_hash);

    if (!passwordMatch) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });

    res.json({ message: 'Login successful', token, user: { id: user.id, email: user.email, username: user.username } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.post('/checkout', async (req, res) => {
  try {
    const { priceId, customerId } = req.body;

    const session = await stripe.checkout.sessions.create({
      customer: customerId,
      payment_method_types: ['card'],
      line_items: [{ price: priceId, quantity: 1 }],
      mode: 'subscription',
      success_url: 'https://ecp.anchoredexecutive.com/success',
      cancel_url: 'https://ecp.anchoredexecutive.com/cancel',
    });

    res.json({ sessionId: session.id });
  } catch (err) {
    console.error('Checkout error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.post('/webhook/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

  try {
    const event = stripe.webhooks.constructEvent(req.body, sig, webhookSecret);

    if (event.type === 'customer.subscription.updated' || event.type === 'customer.subscription.created') {
      const subscription = event.data.object;
      const customerId = subscription.customer;

      const { data: user } = await supabase
        .from('users')
        .select('id')
        .eq('stripe_customer_id', customerId)
        .single();

      if (user) {
        await supabase
          .from('users')
          .update({ subscription_tier: 'active' })
          .eq('id', user.id);
      }
    }

    res.json({ received: true });
  } catch (err) {
    console.error('Webhook error:', err);
    res.status(400).json({ error: 'Webhook error' });
  }
});

app.listen(PORT, () => {
  console.log(`ECP Backend running on http://localhost:${PORT}`);
  console.log(`Webhook listening at http://0.0.0.0:${PORT}/webhook/stripe`);
});
