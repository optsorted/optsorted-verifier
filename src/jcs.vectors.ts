/**
 * RFC 8785 vectors (§3.2.2, §3.2.3, Appendix B, the reference weird.json and structures.json) plus
 * a ledger-like record, with the canonical text each must produce. Test data only (not built).
 */
export const inputs: unknown[] = [
  JSON.parse(
    '{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],' +
      ' "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",' +
      ' "literals": [null, true, false]}',
  ),
  JSON.parse(
    '{"\\u20ac": "Euro Sign", "\\r": "Carriage Return", "\\u000a": "Newline", "1": "One",' +
      ' "\\u0080": "Control\\u007f", "\\ud83d\\ude02": "Smiley",' +
      ' "\\u00f6": "Latin Small Letter O With Diaeresis",' +
      ' "\\ufb33": "Hebrew Letter Dalet With Dagesh", "</script>": "Browser Challenge"}',
  ),
  JSON.parse(
    '{"1": {"f": {"f": "hi","F": 5} ,"\\n": 56.0}, "10": { }, "": "empty", "a": { },' +
      ' "111": [ {"e": "yes","E": "no" } ], "A": { }}',
  ),
  ...[
    '0000000000000000',
    '8000000000000000',
    '0000000000000001',
    '7fefffffffffffff',
    '4340000000000000',
    '44b52d02c7e14af6',
    '444b1ae4d6e2ef50',
    '3eb0c6f7a0b5ed8c',
    '41b3de4355555553',
    'becbf647612f3696',
    '43143ff3c1cb0959',
  ].map((h) => Buffer.from(h, 'hex').readDoubleBE(0)),
  {
    id: '0192f0c4-7d2a-7c3e-9a1b-2f3e4d5c6b7a',
    seq: 42,
    occurred_at: '2026-10-29T10:00:00.000Z',
    purpose_ids: ['b', 'a'],
    context: { campaignId: 'x', ऐप: 'हिन्दी' },
    expires_at: null,
  },
];

/** jcs(inputs[i]) must equal expected[i], byte for byte. */
export const expected: string[] = [
  '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
  '{"\\n":"Newline","\\r":"Carriage Return","1":"One","</script>":"Browser Challenge","\u0080":"Control\u007f","ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign","😂":"Smiley","דּ":"Hebrew Letter Dalet With Dagesh"}',
  '{"":"empty","1":{"\\n":56,"f":{"F":5,"f":"hi"}},"10":{},"111":[{"E":"no","e":"yes"}],"A":{},"a":{}}',
  '0',
  '0',
  '5e-324',
  '1.7976931348623157e+308',
  '9007199254740992',
  '1e+23',
  '1e+21',
  '9.999999999999997e-7',
  '333333333.3333332',
  '-0.0000033333333333333333',
  '1424953923781206.2',
  '{"context":{"campaignId":"x","ऐप":"हिन्दी"},"expires_at":null,"id":"0192f0c4-7d2a-7c3e-9a1b-2f3e4d5c6b7a","occurred_at":"2026-10-29T10:00:00.000Z","purpose_ids":["b","a"],"seq":42}',
];
