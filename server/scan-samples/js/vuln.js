// Vulnerable sample: dynamic code execution + committed test secret.
const userInput = req.query.cmd;
eval(userInput);
const stripeKey = 'sk_live_abcdefghijklmnop1234';
module.exports = { userInput, stripeKey };
