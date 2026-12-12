// Corrected sample: no eval, no committed secret.
const userInput = req.query.cmd;
const data = JSON.parse(userInput);
module.exports = data;
