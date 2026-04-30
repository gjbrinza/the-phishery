// PUCNN v3 — Pure JavaScript Inference Engine
// Weights are loaded from model/pucnnv3.bin (float32, row-major, fixed layout).
// Forward pass mirrors the PyTorch model exactly:
//   Embedding → Conv1D(tanh) → GlobalMaxPool → Dense(SELU)×2 → Output(softmax)

(function () {
  "use strict";

  // ── Hyperparameters ────────────────────────────────────────────────────────
  const MAX_URL_LEN  = 256;
  const VOCAB_SIZE   = 69;   // 0=pad, 1..68=alphabet chars
  const EMBED_DIM    = 128;
  const CONV_FILTERS = 128;
  const CONV_KERNEL  = 10;
  const DENSE_UNITS  = 128;

  // SELU activation constants (Klambauer et al. 2017)
  const SELU_ALPHA = 1.6732632423543772;
  const SELU_SCALE = 1.0507009873554804;

  // ── Character → index (matches pucnn_config.json exactly) ─────────────────
  const CHAR2IDX = {
    "a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9,"j":10,
    "k":11,"l":12,"m":13,"n":14,"o":15,"p":16,"q":17,"r":18,"s":19,"t":20,
    "u":21,"v":22,"w":23,"x":24,"y":25,"z":26,
    "0":27,"1":28,"2":29,"3":30,"4":31,"5":32,"6":33,"7":34,"8":35,"9":36,
    "-":37,".":38,"_":39,"~":40,":":41,"/":42,"?":43,"#":44,"[":45,"]":46,
    "@":47,"!":48,"$":49,"&":50,"'":51,"(":52,")":53,"*":54,"+":55,",":56,
    ";":57,"=":58,"%":59,"{":60,"}":61,"|":62,"\\":63,"^":64,"<":65,">":66,
    "\"":67,"`":68
  };

  // ── Binary weight layout (matches extract_weights.py order) ───────────────
  // Weights in pucnnv3.bin are float32, concatenated in this exact order:
  const WEIGHT_LAYOUT = [
    { key: "emb",   count: VOCAB_SIZE   * EMBED_DIM                      }, // embedding.weight
    { key: "convW", count: CONV_FILTERS * EMBED_DIM * CONV_KERNEL         }, // conv.weight
    { key: "convB", count: CONV_FILTERS                                   }, // conv.bias
    { key: "d1W",   count: DENSE_UNITS  * CONV_FILTERS                   }, // dense1.weight
    { key: "d1B",   count: DENSE_UNITS                                    }, // dense1.bias
    { key: "d2W",   count: DENSE_UNITS  * DENSE_UNITS                    }, // dense2.weight
    { key: "d2B",   count: DENSE_UNITS                                    }, // dense2.bias
    { key: "outW",  count: 2            * DENSE_UNITS                    }, // output.weight
    { key: "outB",  count: 2                                              }, // output.bias
  ];

  // ── Weight cache ───────────────────────────────────────────────────────────
  let _W        = null;
  let _loadingP = null;

  function _loadWeights() {
    if (_W)        return Promise.resolve(_W);
    if (_loadingP) return _loadingP;

    _loadingP = fetch(chrome.runtime.getURL("model/pucnnv3.bin"))
      .then(function (res) {
        if (!res.ok) throw new Error("pucnnv3.bin fetch failed: " + res.status);
        return res.arrayBuffer();
      })
      .then(function (buf) {
        var all = new Float32Array(buf);
        var w = {};
        var off = 0;
        for (var i = 0; i < WEIGHT_LAYOUT.length; i++) {
          var item = WEIGHT_LAYOUT[i];
          w[item.key] = all.slice(off, off + item.count);
          off += item.count;
        }
        _W = w;
        _loadingP = null;
        return w;
      });

    return _loadingP;
  }

  // ── Math primitives ────────────────────────────────────────────────────────

  function _selu(x) {
    return x > 0
      ? SELU_SCALE * x
      : SELU_SCALE * SELU_ALPHA * (Math.exp(x) - 1);
  }

  // y[o] = b[o] + sum_i  W[o*inSz + i] * x[i]
  function _linear(W, b, x, outSz, inSz) {
    var y = new Float32Array(outSz);
    for (var o = 0; o < outSz; o++) {
      var s = b[o];
      var row = o * inSz;
      for (var i = 0; i < inSz; i++) s += W[row + i] * x[i];
      y[o] = s;
    }
    return y;
  }

  // ── Forward pass ──────────────────────────────────────────────────────────
  function _infer(rawUrl) {
    return _loadWeights().then(function (w) {

      // 1. Preprocess: strip scheme, lowercase
      var urlStr = rawUrl.replace(/^https?:\/\//i, "").toLowerCase();

      // 2. Embedding lookup — build transposed layout (EMBED_DIM × MAX_URL_LEN)
      //    so Conv1D inner loop reads contiguous memory.
      var seqLen = MAX_URL_LEN;
      var embT   = new Float32Array(EMBED_DIM * seqLen); // [channel][time]
      for (var t = 0; t < seqLen; t++) {
        var ch  = t < urlStr.length ? urlStr[t] : null;
        var idx = (ch !== null && CHAR2IDX[ch]) ? CHAR2IDX[ch] : 0;
        var src = idx * EMBED_DIM;
        for (var d = 0; d < EMBED_DIM; d++) {
          embT[d * seqLen + t] = w.emb[src + d];
        }
      }

      // 3. Conv1D (stride=1, no padding) + tanh — fused with GlobalMaxPool
      //    conv.weight layout: [filter][in_channel][kernel_pos]  (PyTorch default)
      //    out[f,pos] = convB[f] + sum_{c,k} convW[f,c,k] * embT[c, pos+k]
      var convOutLen = seqLen - CONV_KERNEL + 1; // 247
      var pooled = new Float32Array(CONV_FILTERS);

      for (var f = 0; f < CONV_FILTERS; f++) {
        var fOff = f * EMBED_DIM * CONV_KERNEL;
        var fMax = -Infinity;

        for (var pos = 0; pos < convOutLen; pos++) {
          var sum = w.convB[f];
          for (var c = 0; c < EMBED_DIM; c++) {
            var cOff  = fOff + c * CONV_KERNEL;
            var eBase = c * seqLen + pos;
            for (var k = 0; k < CONV_KERNEL; k++) {
              sum += w.convW[cOff + k] * embT[eBase + k];
            }
          }
          var val = Math.tanh(sum);
          if (val > fMax) fMax = val;
        }
        pooled[f] = fMax;
      }

      // 4. Dense1 → SELU
      var d1 = _linear(w.d1W, w.d1B, pooled, DENSE_UNITS, CONV_FILTERS);
      for (var i = 0; i < DENSE_UNITS; i++) d1[i] = _selu(d1[i]);

      // 5. Dense2 → SELU
      var d2 = _linear(w.d2W, w.d2B, d1, DENSE_UNITS, DENSE_UNITS);
      for (var i = 0; i < DENSE_UNITS; i++) d2[i] = _selu(d2[i]);

      // 6. Output logits
      var logits = _linear(w.outW, w.outB, d2, 2, DENSE_UNITS);

      // 7. Softmax → P(phishing | URL)
      var m  = Math.max(logits[0], logits[1]);
      var e0 = Math.exp(logits[0] - m);
      var e1 = Math.exp(logits[1] - m);
      return e1 / (e0 + e1); // probability of class 1 = phishing
    });
  }

  // ── Public API ────────────────────────────────────────────────────────────
  // background.js calls these after importScripts('model/pucnnv3_model.js')
  self.pucnnInfer   = _infer;       // pucnnInfer(url) → Promise<number 0..1>
  self.pucnnPreload = _loadWeights; // warm the weight cache on service worker start
})();
