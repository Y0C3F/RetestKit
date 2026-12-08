/**
 * RetestKit 3D Cyber-Globe & Subdomain Orbit Engine (Three.js)
 * Renders an interactive 3D wireframe globe, dual orbital rings, starfield,
 * and dynamic orbiting satellite nodes representing discovered subdomains.
 */
(function () {
  let scene = null;
  let camera = null;
  let renderer = null;
  let coreWire = null;
  let coreInner = null;
  let ring1 = null;
  let ring2 = null;
  let stars = null;
  let satellitesGroup = null;
  let satelliteNodes = [];
  let scanning = false;
  let mouseX = 0;
  let mouseY = 0;
  let rafId = null;

  function init(canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || typeof THREE === "undefined") return;

    const parent = canvas.parentElement;
    const width = parent?.clientWidth || 640;
    const height = parent?.clientHeight || 240;

    scene = new THREE.Scene();
    camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 100);
    camera.position.set(0, 0.3, 6.2);

    renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);

    // Core wireframe icosahedron
    const geo = new THREE.IcosahedronGeometry(1.45, 2);
    const wireMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      wireframe: true,
      transparent: true,
      opacity: 0.42,
    });
    coreWire = new THREE.Mesh(geo, wireMat);
    scene.add(coreWire);

    // Inner energy sphere
    const innerGeo = new THREE.SphereGeometry(0.92, 24, 24);
    const innerMat = new THREE.MeshBasicMaterial({
      color: 0x6366f1,
      transparent: true,
      opacity: 0.22,
    });
    coreInner = new THREE.Mesh(innerGeo, innerMat);
    scene.add(coreInner);

    // Orbital Rings
    const r1Geo = new THREE.TorusGeometry(2.1, 0.018, 12, 90);
    const r1Mat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.5 });
    ring1 = new THREE.Mesh(r1Geo, r1Mat);
    ring1.rotation.x = Math.PI / 2.6;
    ring1.rotation.y = 0.25;
    scene.add(ring1);

    const r2Geo = new THREE.TorusGeometry(2.55, 0.014, 12, 90);
    const r2Mat = new THREE.MeshBasicMaterial({ color: 0x818cf8, transparent: true, opacity: 0.35 });
    ring2 = new THREE.Mesh(r2Geo, r2Mat);
    ring2.rotation.x = -Math.PI / 3.1;
    ring2.rotation.y = -0.35;
    scene.add(ring2);

    // Ambient cyber starfield
    const starCount = 220;
    const positions = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      positions[i * 3] = (Math.random() - 0.5) * 18;
      positions[i * 3 + 1] = (Math.random() - 0.5) * 10;
      positions[i * 3 + 2] = (Math.random() - 0.5) * 10 - 2;
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    const starMat = new THREE.PointsMaterial({ color: 0x7dd3fc, size: 0.045, transparent: true, opacity: 0.65 });
    stars = new THREE.Points(starGeo, starMat);
    scene.add(stars);

    satellitesGroup = new THREE.Group();
    scene.add(satellitesGroup);

    const hostEl = canvas.closest("section") || parent || window;
    hostEl.addEventListener("mousemove", (e) => {
      const rect = canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      mouseX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
      mouseY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
    });

    window.addEventListener("resize", () => {
      if (!renderer || !camera || !parent) return;
      const w = parent.clientWidth || 640;
      const h = parent.clientHeight || 240;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    });

    animate();
  }

  function animate() {
    rafId = requestAnimationFrame(animate);
    if (!renderer || !scene || !camera) return;

    const t = performance.now() * 0.001;
    const speed = scanning ? 2.8 : 0.45;

    if (coreWire) {
      coreWire.rotation.y += 0.005 * speed;
      coreWire.rotation.x += 0.002 * speed;
      const pulse = scanning ? 1 + Math.sin(t * 7) * 0.06 : 1 + Math.sin(t * 1.8) * 0.025;
      coreWire.scale.setScalar(pulse);
    }
    if (coreInner) {
      coreInner.rotation.y -= 0.004 * speed;
    }
    if (ring1) {
      ring1.rotation.z += 0.006 * speed;
    }
    if (ring2) {
      ring2.rotation.z -= 0.0045 * speed;
    }
    if (stars) {
      stars.rotation.y += 0.0007;
    }

    // Orbit subdomain satellite nodes
    satelliteNodes.forEach((sat) => {
      sat.angle += sat.speed * (scanning ? 2.2 : 1);
      sat.mesh.position.x = Math.cos(sat.angle) * sat.radius;
      sat.mesh.position.z = Math.sin(sat.angle) * sat.radius;
      sat.mesh.position.y = Math.sin(sat.angle * 1.5 + sat.phase) * sat.tilt;
    });

    // Smooth camera parallax
    camera.position.x += (mouseX * 0.65 - camera.position.x) * 0.05;
    camera.position.y += (-mouseY * 0.45 + 0.3 - camera.position.y) * 0.05;
    camera.lookAt(0, 0, 0);

    renderer.render(scene, camera);
  }

  function setScanning(active) {
    scanning = !!active;
    if (!coreWire || !ring1) return;
    if (scanning) {
      coreWire.material.color.setHex(0x22d3ee);
      coreWire.material.opacity = 0.72;
      coreInner.material.color.setHex(0xa855f7);
      ring1.material.color.setHex(0x22d3ee);
    } else {
      coreWire.material.opacity = 0.45;
    }
  }

  function setAuditState(score, subdomains) {
    if (!coreWire || !satellitesGroup) return;
    const s = Number(score ?? 70);
    const hex = s >= 85 ? 0x10b981 : s >= 65 ? 0x38bdf8 : s >= 45 ? 0xf59e0b : 0xf43f5e;
    coreWire.material.color.setHex(hex);
    coreInner.material.color.setHex(hex);
    ring1.material.color.setHex(hex);

    // Clear previous satellites
    while (satellitesGroup.children.length > 0) {
      const child = satellitesGroup.children[0];
      satellitesGroup.remove(child);
      child.geometry?.dispose?.();
      child.material?.dispose?.();
    }
    satelliteNodes = [];

    const count = Math.min((subdomains || []).length, 24);
    for (let i = 0; i < count; i++) {
      const nodeGeo = new THREE.SphereGeometry(0.065, 10, 10);
      const nodeMat = new THREE.MeshBasicMaterial({ color: hex, transparent: true, opacity: 0.9 });
      const mesh = new THREE.Mesh(nodeGeo, nodeMat);
      satellitesGroup.add(mesh);
      satelliteNodes.push({
        mesh,
        radius: 2.0 + (i % 4) * 0.32,
        angle: (i / Math.max(1, count)) * Math.PI * 2,
        speed: 0.008 + (i % 3) * 0.004,
        tilt: 0.35 + (i % 5) * 0.14,
        phase: i * 0.7,
      });
    }
  }

  window.RetestKit3D = { init, setScanning, setAuditState };
})();
