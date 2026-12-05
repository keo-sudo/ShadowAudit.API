// ShadowAudit - dibujo en ASCII puro (original). Se muestra en un <pre> con textContent.
(function () {
  'use strict';
  window.SA_ART = { pc: String.raw`
.-------------------------.
| .---------------------. |
| | > _                 | |
| |                     | |
| |                     | |
| '---------------------' |
'-------------------------'
        _|_______|_
        '-----------'
`.replace(/^\n/, '').replace(/\n$/, '') };
}());
