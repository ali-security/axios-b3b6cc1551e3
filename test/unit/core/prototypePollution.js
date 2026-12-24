"use strict";

var assert = require('assert');
var utils = require('../../../lib/utils');
var mergeConfig = require('../../../lib/core/mergeConfig');

describe("Prototype Pollution Protection", function () {
  afterEach(function () {
    // Clean up any pollution that might have occurred
    delete Object.prototype.polluted;
    delete Object.prototype.data;
    delete Object.prototype.paramsSerializer;
    delete Object.prototype.serialize;
  });

  describe("utils.merge", function () {
    it("should filter __proto__ key at top level", function () {
      const result = utils.merge(
        {},
        { __proto__: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
    });

    it("should filter constructor key at top level", function () {
      const result = utils.merge(
        {},
        { constructor: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("constructor"), false);
    });

    it("should filter prototype key at top level", function () {
      const result = utils.merge(
        {},
        { prototype: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("prototype"), false);
    });

    it("should filter __proto__ key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            __proto__: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("__proto__"), false);
    });

    it("should filter constructor key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            constructor: { prototype: { polluted: "nested" } },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("constructor"), false);
    });

    it("should filter prototype key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            prototype: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("prototype"), false);
    });

    it("should filter dangerous keys in deeply nested objects", function () {
      const result = utils.merge(
        {},
        {
          level1: {
            level2: {
              __proto__: { polluted: "deep" },
              prototype: { polluted: "deep" },
              safe: "value",
            },
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.level1.level2.safe, "value");
      assert.strictEqual(
        result.level1.level2.hasOwnProperty("__proto__"),
        false,
      );
    });

    it("should still merge regular properties correctly", function () {
      const result = utils.merge({ a: 1, b: { c: 2 } }, { b: { d: 3 }, e: 4 });

      assert.strictEqual(result.a, 1);
      assert.strictEqual(result.b.c, 2);
      assert.strictEqual(result.b.d, 3);
      assert.strictEqual(result.e, 4);
    });

    it("should handle JSON.parse payloads safely", function () {
      const malicious = JSON.parse('{"__proto__": {"polluted": "yes"}}');
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
    });

    it("should handle nested JSON.parse payloads safely", function () {
      const malicious = JSON.parse(
        '{"headers": {"constructor": {"prototype": {"polluted": "yes"}}}}',
      );
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers.hasOwnProperty("constructor"), false);
    });
  });

  describe("mergeConfig", function () {
    it("should filter dangerous keys at top level", function () {
      const result = mergeConfig(
        {},
        {
          __proto__: { polluted: "yes" },
          constructor: { polluted: "yes" },
          prototype: { polluted: "yes" },
          url: "/api/test",
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.url, "/api/test");
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
      assert.strictEqual(result.hasOwnProperty("constructor"), false);
      assert.strictEqual(result.hasOwnProperty("prototype"), false);
    });

    it("should filter dangerous keys in headers", function () {
      const result = mergeConfig(
        {},
        {
          headers: {
            __proto__: { polluted: "yes" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("__proto__"), false);
    });

    it("should filter dangerous keys in custom config properties", function () {
      const result = mergeConfig(
        {},
        {
          customProp: {
            __proto__: { polluted: "yes" },
            safe: "value",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.customProp.safe, "value");
      assert.strictEqual(result.customProp.hasOwnProperty("__proto__"), false);
    });

    it("should still merge configs correctly", function () {
      const config1 = {
        baseURL: "https://api.example.com",
        timeout: 1000,
        headers: {
          common: {
            Accept: "application/json",
          },
        },
      };

      const config2 = {
        url: "/users",
        timeout: 5000,
        headers: {
          common: {
            "Content-Type": "application/json",
          },
        },
      };

      const result = mergeConfig(config1, config2);

      assert.strictEqual(result.baseURL, "https://api.example.com");
      assert.strictEqual(result.url, "/users");
      assert.strictEqual(result.timeout, 5000);
      assert.strictEqual(result.headers.common.Accept, "application/json");
      assert.strictEqual(
        result.headers.common["Content-Type"],
        "application/json",
      );
    });
  });

  describe("inherited request config", function () {
    function captureAdapter(store) {
      return function adapter(config) {
        store.config = config;

        return Promise.resolve({
          data: null,
          status: 200,
          statusText: "OK",
          headers: {},
          config: config,
        });
      };
    }

    it("should not copy inherited data into bodyless request aliases", function (done) {
      var axios = require("../../../index");

      Object.prototype.data = "polluted";

      axios.get("/users", {
        adapter: function adapter(config) {
          assert.strictEqual(config.data, undefined);

          return Promise.resolve({
            data: null,
            status: 200,
            statusText: "OK",
            headers: {},
            config: config,
          });
        },
      }).then(function () {
        done();
      }).catch(done);
    });

    it("should not send inherited data on any bodyless alias or direct request", function () {
      var axios = require("../../../index");
      var seen = [];

      Object.prototype.data = "polluted";

      function track(label) {
        var store = {};
        seen.push({ label: label, store: store });
        return captureAdapter(store);
      }

      return Promise.all([
        axios.delete("/users", { adapter: track("delete") }),
        axios.head("/users", { adapter: track("head") }),
        axios.options("/users", { adapter: track("options") }),
        axios.request({ url: "/users", method: "get", adapter: track("request") }),
        axios("/users", { adapter: track("axios(url)") }),
        axios.post("/users", undefined, { adapter: track("post") }),
      ]).then(function () {
        seen.forEach(function (entry) {
          assert.strictEqual(entry.store.config.data, undefined, entry.label + " must not send inherited data");
        });
      });
    });

    it("should still send own data on bodyless aliases", function () {
      var axios = require("../../../index");
      var store = {};

      Object.prototype.data = "polluted";

      return axios.delete("/users", {
        data: { id: 1 },
        adapter: captureAdapter(store),
      }).then(function () {
        assert.deepStrictEqual(JSON.parse(store.config.data), { id: 1 });
      });
    });

    it("should not use or convert a paramsSerializer function inherited from Object.prototype", function () {
      var axios = require("../../../index");
      var store = {};
      var serializerCalled = false;

      Object.prototype.paramsSerializer = function pollutedSerializer() {
        serializerCalled = true;
        return "polluted=1";
      };

      return axios.get("/users", {
        params: { safe: "1" },
        adapter: captureAdapter(store),
      }).then(function () {
        assert.strictEqual(
          Object.prototype.hasOwnProperty.call(store.config, "paramsSerializer"),
          false,
        );
        assert.strictEqual(serializerCalled, false);
      });
    });

    it("should still use an own paramsSerializer object", function () {
      var axios = require("../../../index");
      var store = {};

      function serialize() {
        return "own=1";
      }

      assert.strictEqual(
        axios.getUri({ url: "/foo", params: { a: "b" }, paramsSerializer: { serialize: serialize } }),
        "/foo?own=1",
      );

      return axios.get("/users", {
        params: { a: "b" },
        paramsSerializer: { serialize: serialize },
        adapter: captureAdapter(store),
      }).then(function () {
        assert.strictEqual(store.config.paramsSerializer.serialize, serialize);
      });
    });

    it("should not use an inherited paramsSerializer in getUri", function () {
      var axios = require("../../../index");

      Object.prototype.paramsSerializer = {
        serialize: function serialize() {
          return "polluted=1";
        },
      };

      assert.strictEqual(axios.getUri({ url: "/foo", params: { a: "b" } }), "/foo?a=b");

      Object.prototype.paramsSerializer = function pollutedSerializer() {
        return "polluted=1";
      };

      assert.strictEqual(axios.getUri({ url: "/foo", params: { a: "b" } }), "/foo?a=b");
    });

    it("should not use inherited serializer fields of an empty paramsSerializer in getUri", function () {
      var axios = require("../../../index");

      Object.defineProperty(Object.prototype, "serialize", {
        value: function pollutedSerialize() {
          return "polluted=1";
        },
        configurable: true,
      });

      assert.strictEqual(
        axios.getUri({ url: "/foo", params: { a: "b" }, paramsSerializer: {} }),
        "/foo?a=b",
      );
    });
  });
});
