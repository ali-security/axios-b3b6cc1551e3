'use strict';

var assert = require('assert');
var axios = require('../../../index');
var estimate = require('../../../lib/helpers/estimateDataURLDecodedBytes');

describe('encoded body length', function () {
  function TestBlob(parts) {
    this.size = parts.reduce(function (total, part) { return total + part.length; }, 0);
  }

  ['BASE64=x', 'base64=x', 'base64note=x'].forEach(function (parameter) {
    var url = 'data:text/plain;' + parameter + ';,abcd';
    it('counts ordinary metadata parameter ' + parameter + ' as text', function () {
      assert.strictEqual(estimate(url), 4);
    });

    ['text', 'arraybuffer', 'stream', 'blob'].forEach(function (responseType) {
      it('checks data URL bytes before returning ' + responseType + ' with ' + parameter, async function () {
        await assert.rejects(axios.get(url, {
          maxContentLength: 3,
          responseType: responseType,
          env: {Blob: TestBlob}
        }), function (error) {
          return error.code === 'ERR_BAD_RESPONSE';
        });
        var response = await axios.get(url, {
          maxContentLength: 4,
          responseType: responseType,
          env: {Blob: TestBlob}
        });
        if (responseType === 'blob') {
          assert.strictEqual(response.data.size, 4);
        } else if (responseType === 'stream') {
          var chunks = [];
          for await (var chunk of response.data) chunks.push(chunk);
          assert.strictEqual(Buffer.concat(chunks).toString(), 'abcd');
        } else {
          assert.strictEqual(response.data.toString(), 'abcd');
        }
      });
    });
  });

  ['TQ', 'TWE', 'TWFu', 'TQ=='].forEach(function (encoded) {
    it('counts a base64 body of length ' + encoded.length, async function () {
      var url = 'data:text/plain;base64,' + encoded;
      var expected = Buffer.from(encoded, 'base64');
      assert.strictEqual(estimate(url), expected.length);
      var response = await axios.get(url, {maxContentLength: expected.length, responseType: 'arraybuffer'});
      assert.deepStrictEqual(response.data, expected);
      await assert.rejects(axios.get(url, {maxContentLength: expected.length - 1}), function (error) {
        return error.code === 'ERR_BAD_RESPONSE';
      });
    });
  });
});
