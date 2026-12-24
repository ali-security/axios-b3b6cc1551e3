var assert = require('assert');
var xhrAdapter = require('../../../lib/adapters/xhr');

function FakeXMLHttpRequest() {
  this.requestHeaders = {};
  this.readyState = 0;
  this.status = 0;
  this.statusText = '';
  this.responseText = '';
  this.onloadend = null;
  FakeXMLHttpRequest.last = this;
}

FakeXMLHttpRequest.prototype.open = function open(method, url) {
  this.method = method;
  this.url = url;
};

FakeXMLHttpRequest.prototype.setRequestHeader = function setRequestHeader(key, value) {
  this.requestHeaders[key] = value;
};

FakeXMLHttpRequest.prototype.getAllResponseHeaders = function getAllResponseHeaders() {
  return '';
};

FakeXMLHttpRequest.prototype.send = function send() {
  var self = this;

  setTimeout(function () {
    self.readyState = 4;
    self.status = 200;
    self.statusText = 'OK';
    self.onloadend();
  });
};

function requestConfig(extra) {
  return Object.assign({
    url: '/foo',
    method: 'get',
    headers: {},
    validateStatus: function validateStatus(status) {
      return status >= 200 && status < 300;
    }
  }, extra);
}

describe('supports xhr adapter config handling', function () {
  var originalXMLHttpRequest;
  var originalBtoa;

  beforeEach(function () {
    originalXMLHttpRequest = global.XMLHttpRequest;
    originalBtoa = global.btoa;
    global.XMLHttpRequest = FakeXMLHttpRequest;
    if (typeof global.btoa !== 'function') {
      global.btoa = function btoa(str) {
        return Buffer.from(str, 'binary').toString('base64');
      };
    }
    FakeXMLHttpRequest.last = null;
  });

  afterEach(function () {
    if (originalXMLHttpRequest === undefined) {
      delete global.XMLHttpRequest;
    } else {
      global.XMLHttpRequest = originalXMLHttpRequest;
    }
    if (originalBtoa === undefined) {
      delete global.btoa;
    } else {
      global.btoa = originalBtoa;
    }
    delete Object.prototype.auth;
    delete Object.prototype.username;
    delete Object.prototype.password;
    delete Object.prototype.paramsSerializer;
    delete Object.prototype.serialize;
    delete Object.prototype.encode;
  });

  it('should send own HTTP Basic auth credentials', function () {
    return xhrAdapter(requestConfig({ auth: { username: 'Aladdin', password: 'open sesame' } })).then(function () {
      assert.strictEqual(FakeXMLHttpRequest.last.requestHeaders.Authorization, 'Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==');
    });
  });

  it('should normalize nullish own HTTP Basic auth credentials to empty strings', function () {
    return xhrAdapter(requestConfig({ auth: { username: undefined, password: null } })).then(function () {
      assert.strictEqual(FakeXMLHttpRequest.last.requestHeaders.Authorization, 'Basic Og==');
    });
  });

  it('should not use inherited HTTP Basic auth credentials for an empty auth object', function () {
    Object.prototype.username = 'polluted-user';
    Object.prototype.password = 'polluted-pass';

    return xhrAdapter(requestConfig({ auth: {} })).then(function () {
      assert.strictEqual(FakeXMLHttpRequest.last.requestHeaders.Authorization, 'Basic Og==');
    });
  });

  it('should not use an auth object inherited from Object.prototype', function () {
    Object.prototype.auth = { username: 'polluted-user', password: 'polluted-pass' };

    return xhrAdapter(requestConfig()).then(function () {
      assert.strictEqual(FakeXMLHttpRequest.last.requestHeaders.Authorization, undefined);
    });
  });

  it('should not use a paramsSerializer inherited from Object.prototype', function () {
    var serializerCalled = false;

    Object.prototype.paramsSerializer = {
      serialize: function pollutedSerialize() {
        serializerCalled = true;
        return 'polluted=1';
      }
    };

    return xhrAdapter(requestConfig({ params: { safe: '1' } })).then(function () {
      assert.strictEqual(FakeXMLHttpRequest.last.url, '/foo?safe=1');
      assert.strictEqual(serializerCalled, false);
    });
  });

  it('should not use inherited serializer fields of an empty paramsSerializer', function () {
    Object.defineProperty(Object.prototype, 'serialize', {
      value: function pollutedSerialize() {
        return 'polluted=1';
      },
      configurable: true
    });
    Object.defineProperty(Object.prototype, 'encode', {
      value: function pollutedEncode() {
        return 'polluted';
      },
      configurable: true
    });

    return xhrAdapter(requestConfig({ params: { safe: 'a b' }, paramsSerializer: {} })).then(function () {
      assert.strictEqual(FakeXMLHttpRequest.last.url, '/foo?safe=a+b');
    });
  });

  it('should still use an own paramsSerializer', function () {
    return xhrAdapter(requestConfig({
      params: { safe: '1' },
      paramsSerializer: {
        serialize: function serialize() {
          return 'own=1';
        }
      }
    })).then(function () {
      assert.strictEqual(FakeXMLHttpRequest.last.url, '/foo?own=1');
    });
  });
});
