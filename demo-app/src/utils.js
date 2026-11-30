const _ = require('lodash');

/**
 * Formats an inventory item for API output.
 * Note: Uses _.pick and _.capitalize only (does not use _.template or _.merge).
 */
function formatItem(item) {
  const safeFields = _.pick(item, ['id', 'name', 'category', 'riskLevel']);
  return {
    ...safeFields,
    category: _.capitalize(safeFields.category || 'general')
  };
}

module.exports = { formatItem };
