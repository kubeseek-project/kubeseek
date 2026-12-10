# dashboard/ — KubeSeek 대시보드

`kubeseek-server`의 `/api/v1`(`contracts/api/openapi.yaml`)을 쓰는 웹 화면이다.

- `frontend/`: React 19 + Vite + TypeScript + Tailwind 4. 빌드 결과 `frontend/dist/`를
  `kubeseek-server --dashboard frontend/dist`가 API와 같은 출처로 제공한다.
- `licenses/`: 대시보드가 쓰는 shadcn/ui 부품과 CSS의 라이선스(MIT).
- CIS·컴플라이언스 화면은 없다.

## 개발

Node 22.18 이상과 npm이 필요하다.

```
cd dashboard/frontend
npm ci
npm test          # 단위 테스트 + API 타입이 계약과 같은지 확인
npm run build     # 타입 검사 + dist/ 빌드
```

- `npm run dev`: Vite 개발 서버(127.0.0.1:5173). `/api`를 `KUBESEEK_API`(기본 `http://127.0.0.1:8080`)의
  `kubeseek-server`로 넘긴다.
- `npm run gen:api`: `contracts/api/openapi.yaml`이 바뀌면 `src/api/schema.d.ts`를 다시 만든다.
  손으로 고치지 않는다. 다르면 `npm test`가 실패한다.

## 구조

| 경로 | 내용 |
|---|---|
| `src/api/` | 생성된 타입(`schema.d.ts`)과 API 클라이언트 |
| `src/lib/` | 라우팅(해시), 형식, 경로 묶음·이름 풀이·조치 지점, 경로 그래프 모델과 배치(`graph.ts`), 자산 구조 그래프·프로젝트 범위·CSV(`assets.ts`), 조치 추천 문서 읽기, 테마, WebMCP. 테스트 `lib.test.ts` |
| `src/screens/` | 대시보드, 자산, 보안 그래프(경로 표와 상세 시트), 조치 추천, 보고서, 프로젝트·운영, 평가 기록, 설정 |
| `src/components/` | 사이드바·상단 바, 경로 그래프(SVG), 자산 구조 그래프와 상세 시트(`asset-explorer.tsx`), 예외·조치 상태(`manage.tsx`), 차트, 분석 근거, 공통 부품 |
| `src/components/ui/` | shadcn/ui 부품 |
| `src/styles/` | 화면 CSS(`ksc-` 접두사)와 `kubeseek.css`, 색 토큰 `theme.css` |

모양: 다크 기본에 라이트 전환, 아이콘 레일 사이드바,
보안 그래프의 경로 표와 오른쪽 상세 시트.
