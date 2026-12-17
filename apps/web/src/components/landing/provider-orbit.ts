const turn = 2 * Math.PI;
const segments = 72;

export const rings = [
  // Nested, untilted ellipses never cross, so two resources cannot collide.
  { width: 0.17, height: 0.17, tilt: 0, speed: 0.3 },
  { width: 0.315, height: 0.315, tilt: 0, speed: -0.2 },
  // Outer ring: the MCP servers, CLIs and providers Phantom connects to.
  { width: 0.445, height: 0.445, tilt: 0, speed: 0.06 },
];

const ringColors: [number, number, number][] = [[0.56, 0.62, 1], [0.27, 0.83, 0.8], [0.66, 0.55, 0.98]];

export function orbitPoint(ringIndex: number, angle: number) {
  const { width, height, tilt } = rings[ringIndex];
  const x = Math.cos(angle) * width;
  const y = Math.sin(angle) * height;
  return {
    x: 0.5 + x * Math.cos(tilt) - y * Math.sin(tilt),
    y: 0.5 + x * Math.sin(tilt) + y * Math.cos(tilt),
  };
}

export function createOrbitRenderer(canvas: HTMLCanvasElement) {
  const gl = canvas.getContext("webgl", { alpha: true, antialias: true, depth: false, powerPreference: "low-power" });
  if (!gl) return null;

  const vertex = gl.createShader(gl.VERTEX_SHADER);
  const fragment = gl.createShader(gl.FRAGMENT_SHADER);
  const program = gl.createProgram();
  const buffer = gl.createBuffer();
  const dispose = () => {
    gl.deleteBuffer(buffer);
    gl.deleteProgram(program);
    gl.deleteShader(vertex);
    gl.deleteShader(fragment);
  };
  if (!vertex || !fragment || !program || !buffer) {
    dispose();
    return null;
  }

  gl.shaderSource(vertex, `
    attribute vec3 point;
    varying float angle;
    void main() {
      gl_Position = vec4(point.xy, 0.0, 1.0);
      angle = point.z;
    }`);
  gl.shaderSource(fragment, `
    precision mediump float;
    varying float angle;
    uniform float time;
    uniform vec3 color;
    void main() {
      float glow = pow(0.5 + 0.5 * cos(angle - time * 0.7), 12.0);
      gl_FragColor = vec4(color, 0.33 + glow * 0.6);
    }`);
  gl.compileShader(vertex);
  gl.compileShader(fragment);
  gl.attachShader(program, vertex);
  gl.attachShader(program, fragment);
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    dispose();
    return null;
  }

  const points = new Float32Array(rings.length * (segments + 1) * 3);
  let index = 0;
  for (const ring of rings.keys()) {
    for (let segment = 0; segment <= segments; segment++) {
      const angle = segment * turn / segments;
      const { x, y } = orbitPoint(ring, angle);
      points[index++] = x * 2 - 1;
      points[index++] = 1 - y * 2;
      points[index++] = angle;
    }
  }

  gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, points, gl.STATIC_DRAW);
  const point = gl.getAttribLocation(program, "point");
  gl.enableVertexAttribArray(point);
  gl.vertexAttribPointer(point, 3, gl.FLOAT, false, 0, 0);
  const time = gl.getUniformLocation(program, "time");
  const color = gl.getUniformLocation(program, "color");

  return {
    dispose,
    resize(width: number, height: number) {
      const scale = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.max(1, Math.round(width * scale));
      canvas.height = Math.max(1, Math.round(height * scale));
      gl.viewport(0, 0, canvas.width, canvas.height);
    },
    draw(elapsed: number) {
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.uniform1f(time, elapsed % (turn / 0.7));
      for (const ring of rings.keys()) {
        const [r, g, b] = ringColors[ring];
        gl.uniform3f(color, r, g, b);
        gl.drawArrays(gl.LINE_STRIP, ring * (segments + 1), segments + 1);
      }
    },
  };
}
