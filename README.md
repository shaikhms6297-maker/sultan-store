# Sultan Enterprises: IMO Recharge store + admin panel

Customer store at `/`, admin panel at `/admin`. All files sit in one folder (Node.js, SQLite, bcrypt, sessions).

## Run
    npm install
    npm start

First run creates the user `admin` and prints a random password in the terminal.
Pick your own with: `ADMIN_PASSWORD='your-long-password' npm start` (first run only).

## First steps after signing in at /admin
1. Settings: enter your UPI ID (the store cannot take orders until you do), your links, and your notice.
2. Packages: check the prices. The 10-diamond package is seeded at Rs 1 like your current site. Change it if that was a test price.

## How an order works
Customer picks a package, enters Profile ID and phone, pays by UPI, then enters the UTR.
The order shows as "Payment submitted". Check the payment in your UPI or bank app, send the diamonds,
then mark the order Completed (or Rejected if the payment is not found).
Payments are not verified automatically.

## Before going live
- Use HTTPS and start with `NODE_ENV=production`; set a long random `SESSION_SECRET`.
- Sessions reset when the server restarts. Back up `store.db`.
