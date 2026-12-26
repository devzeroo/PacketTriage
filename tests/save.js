// Saves a report of the Evidence & Reports screen as a person does: the format, the review and the download.
module.exports = async (p, format) => {
  await p.selectOption('#rxf', format);
  await p.click('#rxg');
  const [d] = await Promise.all([p.waitForEvent('download'), p.click('#rxv [data-save]')]);
  return d;
};
