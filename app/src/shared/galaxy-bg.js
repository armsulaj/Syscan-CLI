// ---------------------------------------------------------------------------
// Galaxy/outer-space background: a lightweight, dependency-free canvas
// starfield (twinkling stars + the occasional shooting star), layered behind
// the app on top of the existing per-mode nebula glow (the --bg-grad radial
// gradients in styles.css, unchanged). No bundler in this project, so this
// is hand-rolled rather than a pulled-in particle library — it stays zero
// dependency and works fully offline either way.
// ---------------------------------------------------------------------------
(function () {
  const canvas = document.getElementById('galaxyCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let w = 0;
  let h = 0;
  let dpr = 1;
  let stars = [];
  let shootingStars = [];
  let t = 0;
  let resumePending = false;

  function initStars() {
    const count = Math.min(Math.round((w * h) / 9000), 220);
    stars = Array.from({ length: Math.max(count, 40) }, () => ({
      x: Math.random() * w,
      y: Math.random() * h,
      r: Math.random() * 1.3 + 0.3,
      baseAlpha: Math.random() * 0.5 + 0.3,
      phase: Math.random() * Math.PI * 2,
      speed: Math.random() * 0.02 + 0.01,
    }));
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    canvas.style.width = w + 'px';
    canvas.style.height = h + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    initStars();
  }

  function maybeSpawnShootingStar() {
    if (shootingStars.length < 2 && Math.random() < 0.0035) {
      shootingStars.push({
        x: Math.random() * w * 0.6,
        y: Math.random() * h * 0.3,
        len: 70 + Math.random() * 60,
        speed: 7 + Math.random() * 5,
        angle: Math.PI / 5,
        life: 0,
        maxLife: 55,
      });
    }
  }

  function draw() {
    t += 1;
    ctx.clearRect(0, 0, w, h);

    for (const s of stars) {
      const alpha = s.baseAlpha + Math.sin(t * s.speed + s.phase) * 0.25;
      ctx.beginPath();
      ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(255,255,255,${Math.max(0, Math.min(1, alpha))})`;
      ctx.fill();
    }

    maybeSpawnShootingStar();
    shootingStars = shootingStars.filter((s) => s.life < s.maxLife);
    for (const s of shootingStars) {
      const progress = s.life / s.maxLife;
      const alpha = progress < 0.75 ? 1 : Math.max(0, 1 - (progress - 0.75) * 4);
      const x2 = s.x + Math.cos(s.angle) * s.speed * s.life;
      const y2 = s.y + Math.sin(s.angle) * s.speed * s.life;
      const x1 = x2 - Math.cos(s.angle) * s.len;
      const y1 = y2 - Math.sin(s.angle) * s.len;
      const grad = ctx.createLinearGradient(x1, y1, x2, y2);
      grad.addColorStop(0, 'rgba(255,255,255,0)');
      grad.addColorStop(1, `rgba(255,255,255,${alpha})`);
      ctx.strokeStyle = grad;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.stroke();
      s.life += 1;
    }

    if (!document.hidden) {
      requestAnimationFrame(draw);
    } else {
      resumePending = true;
    }
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && resumePending) {
      resumePending = false;
      requestAnimationFrame(draw);
    }
  });

  window.addEventListener('resize', resize);
  resize();
  requestAnimationFrame(draw);
})();
