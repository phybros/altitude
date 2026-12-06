-- An item's chosen colour: a name from the page's palette (e.g. 'teal'), or ''
-- to use the automatic colour. Storing the name, not a hex value, lets the
-- palette be retuned without touching stored rows.
ALTER TABLE nodes ADD COLUMN color TEXT NOT NULL DEFAULT '';
